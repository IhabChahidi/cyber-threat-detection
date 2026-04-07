# pipeline/shutdown.py
"""
Graceful shutdown handler (Item 22).

Registers SIGTERM and SIGINT handlers that set a shared stop-event and
flush any in-flight data before the process exits.  Components that need
to participate in graceful shutdown call ``register_cleanup``.

Usage::

    from pipeline.shutdown import ShutdownHandler
    handler = ShutdownHandler()
    handler.register_cleanup("queue_flush", queue.drain)
    handler.register_cleanup("state_save",  state.save)
    handler.install()          # hooks SIGTERM / SIGINT
    handler.wait_for_shutdown()  # blocks until signal received
"""

from __future__ import annotations

import signal
import sys
import threading
from typing import Any, Callable, Dict, List, Optional

import structlog

log = structlog.get_logger()

_HANDLED_SIGNALS = [signal.SIGTERM, signal.SIGINT]
if hasattr(signal, "SIGHUP"):      # not on Windows
    _HANDLED_SIGNALS.append(signal.SIGHUP)


class ShutdownHandler:
    """
    Centralised SIGTERM / SIGINT handler with ordered cleanup callbacks.

    Args:
        exit_code: Process exit code used after cleanup (default 0).
    """

    def __init__(self, exit_code: int = 0) -> None:
        self._stop_event = threading.Event()
        self._exit_code = exit_code
        self._cleanups: List[Dict[str, Any]] = []
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    @property
    def stop_event(self) -> threading.Event:
        """Shared threading.Event — set when shutdown is requested."""
        return self._stop_event

    @property
    def stopping(self) -> bool:
        return self._stop_event.is_set()

    def register_cleanup(
        self,
        name: str,
        fn: Callable[[], Any],
        priority: int = 50,
    ) -> None:
        """
        Register a cleanup callback.

        Args:
            name:     Human-readable label for logging.
            fn:       Zero-argument callable to call during shutdown.
            priority: Lower value → called first (default 50).
        """
        with self._lock:
            self._cleanups.append({"name": name, "fn": fn, "priority": priority})
            self._cleanups.sort(key=lambda x: x["priority"])

    def install(self) -> None:
        """Hook SIGTERM and SIGINT to the graceful shutdown handler."""
        for sig in _HANDLED_SIGNALS:
            try:
                signal.signal(sig, self._handle_signal)
            except (OSError, ValueError):
                # ValueError is raised when not on main thread
                pass
        log.info("Shutdown handler installed.", signals=[s.name for s in _HANDLED_SIGNALS])

    def trigger(self) -> None:
        """Programmatically trigger shutdown (useful in tests)."""
        self._shutdown(signal_name="programmatic")

    def wait_for_shutdown(self, timeout: Optional[float] = None) -> None:
        """Block until a shutdown signal is received."""
        self._stop_event.wait(timeout=timeout)

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _handle_signal(self, signum: int, _frame: Any) -> None:
        sig_name = signal.Signals(signum).name
        log.info("Shutdown signal received.", signal=sig_name)
        self._shutdown(signal_name=sig_name)

    def _shutdown(self, signal_name: str = "unknown") -> None:
        if self._stop_event.is_set():
            log.info("Shutdown already in progress.")
            return

        self._stop_event.set()
        log.info("Starting graceful shutdown.", trigger=signal_name)

        with self._lock:
            cleanups = list(self._cleanups)

        for entry in cleanups:
            try:
                log.info("Running cleanup.", name=entry["name"])
                entry["fn"]()
            except Exception as exc:
                log.error("Cleanup failed.", name=entry["name"], error=str(exc))

        log.info("Graceful shutdown complete.")
        sys.exit(self._exit_code)
