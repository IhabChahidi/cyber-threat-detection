# pipeline/daemon.py
"""
Daemon / streaming mode for the log collection pipeline.

Runs the full collection cycle on a configurable interval, writing new
events to the output file and stopping gracefully on SIGTERM/SIGINT or
when a stop-event is set programmatically (useful in tests).
"""

from __future__ import annotations

import threading
import time
from typing import Any, Callable, Dict, List, Optional

import structlog

log = structlog.get_logger()


class PipelineDaemon:
    """
    Continuously executes a collection-and-output cycle at a fixed interval.

    Args:
        collect_fn: Zero-argument callable that returns a list of ECS events.
        output_fn: Callable that accepts ``(events, cycle_index)`` and handles
            persistence/forwarding.
        interval_seconds: Seconds to wait between cycles (default 60).
        max_cycles: Stop automatically after this many cycles.  ``None`` means
            run forever (until stopped externally).
        tenant_id: Optional tenant identifier injected into every event under
            ``labels.tenant_id`` for multi-tenant deployments.
    """

    def __init__(
        self,
        collect_fn: Callable[[], List[Dict[str, Any]]],
        output_fn: Callable[[List[Dict[str, Any]], int], None],
        interval_seconds: float = 60.0,
        max_cycles: Optional[int] = None,
        tenant_id: Optional[str] = None,
    ) -> None:
        self._collect_fn = collect_fn
        self._output_fn = output_fn
        self._interval = interval_seconds
        self._max_cycles = max_cycles
        self._tenant_id = tenant_id
        self._stop_event = threading.Event()
        self._cycle_count = 0
        self._thread: Optional[threading.Thread] = None

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def start(self, blocking: bool = True) -> None:
        """
        Start the daemon loop.

        Args:
            blocking: When True (default) the call blocks until the daemon
                is stopped.  When False the loop runs in a background thread
                and this method returns immediately.
        """
        log.info(
            "PipelineDaemon starting.",
            interval_seconds=self._interval,
            max_cycles=self._max_cycles,
            tenant_id=self._tenant_id,
        )
        if blocking:
            self._run()
        else:
            self._thread = threading.Thread(
                target=self._run, daemon=True, name="pipeline-daemon"
            )
            self._thread.start()

    def stop(self) -> None:
        """Signal the daemon to stop after the current cycle completes."""
        log.info("PipelineDaemon stop requested.")
        self._stop_event.set()

    def join(self, timeout: Optional[float] = None) -> None:
        """Block until the background thread exits (non-blocking start only)."""
        if self._thread:
            self._thread.join(timeout=timeout)

    @property
    def cycle_count(self) -> int:
        return self._cycle_count

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _run(self) -> None:
        while not self._stop_event.is_set():
            cycle_start = time.monotonic()
            self._cycle_count += 1
            log.info(
                "PipelineDaemon cycle started.", cycle=self._cycle_count
            )
            try:
                events = self._collect_fn()
                if self._tenant_id:
                    for ev in events:
                        ev.setdefault("labels", {})["tenant_id"] = (
                            self._tenant_id
                        )
                self._output_fn(events, self._cycle_count)
                log.info(
                    "PipelineDaemon cycle completed.",
                    cycle=self._cycle_count,
                    events=len(events),
                )
            except Exception as exc:
                log.error(
                    "PipelineDaemon cycle error.",
                    cycle=self._cycle_count,
                    error=str(exc),
                )

            if self._max_cycles and self._cycle_count >= self._max_cycles:
                log.info("PipelineDaemon reached max cycles, stopping.")
                break

            # Sleep in small increments so stop() is responsive
            elapsed = time.monotonic() - cycle_start
            remaining = max(0.0, self._interval - elapsed)
            _interruptible_sleep(remaining, self._stop_event)

        log.info("PipelineDaemon stopped.", total_cycles=self._cycle_count)


def _interruptible_sleep(
    duration: float, stop_event: threading.Event, tick: float = 0.5
) -> None:
    """Sleep for ``duration`` seconds but wake early if ``stop_event`` is set."""
    deadline = time.monotonic() + duration
    while not stop_event.is_set():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(tick, remaining))
