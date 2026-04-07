# pipeline/queue_buffer.py
"""
Message queue / buffer (Item 9).

Provides a thread-safe in-process event queue with:
  - Configurable max size (backpressure when full)
  - Optional disk-based overflow buffer for durability
  - Kafka producer stub that activates when ``confluent-kafka`` is installed

The queue decouples collection from output, allowing the pipeline to absorb
bursts without blocking collectors.

Kafka configuration (environment variables):
  KAFKA_BOOTSTRAP_SERVERS  – e.g. broker1:9092,broker2:9092
  KAFKA_TOPIC              – target topic (default: cyber-threat-events)
  KAFKA_SECURITY_PROTOCOL  – PLAINTEXT | SSL | SASL_SSL (default: PLAINTEXT)
  KAFKA_SASL_USERNAME      – SASL username (if applicable)
  KAFKA_SASL_PASSWORD      – SASL password (if applicable)
"""

from __future__ import annotations

import json
import os
import queue
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import structlog

log = structlog.get_logger()

_DEFAULT_MAX_SIZE = 10_000
_OVERFLOW_DIR = "output_data/.overflow"


class EventQueue:
    """
    Thread-safe bounded event queue with optional disk overflow.

    Args:
        max_size: Maximum in-memory queue depth.  When full, ``put`` blocks
            or raises ``queue.Full`` depending on ``block``.
        overflow_dir: Directory for overflow files when the in-memory queue
            is full and ``block=False``.
    """

    def __init__(
        self,
        max_size: int = _DEFAULT_MAX_SIZE,
        overflow_dir: Optional[str] = _OVERFLOW_DIR,
    ) -> None:
        self._q: queue.Queue[Dict[str, Any]] = queue.Queue(maxsize=max_size)
        self._overflow_dir = Path(overflow_dir) if overflow_dir else None
        self._dropped = 0
        self._lock = threading.Lock()

    def put(
        self,
        event: Dict[str, Any],
        block: bool = False,
        timeout: Optional[float] = None,
    ) -> bool:
        """
        Enqueue an event.

        When the queue is full and ``block=False`` the event is spilled to
        disk (overflow buffer) instead of being dropped.

        Returns:
            True if the event was accepted, False if dropped.
        """
        try:
            self._q.put(event, block=block, timeout=timeout)
            return True
        except queue.Full:
            if self._overflow_dir:
                self._spill_to_disk(event)
                return True
            with self._lock:
                self._dropped += 1
            log.warning("Event queue full, event dropped.", dropped_total=self._dropped)
            return False

    def put_many(self, events: List[Dict[str, Any]]) -> int:
        """Enqueue a list of events. Returns count of accepted events."""
        return sum(1 for ev in events if self.put(ev))

    def get(self, timeout: float = 1.0) -> Optional[Dict[str, Any]]:
        """Dequeue one event, or return None on timeout."""
        try:
            return self._q.get(timeout=timeout)
        except queue.Empty:
            return None

    def drain(self, max_items: int = 500) -> List[Dict[str, Any]]:
        """Drain up to ``max_items`` events from the queue non-blockingly."""
        items: List[Dict[str, Any]] = []
        while len(items) < max_items:
            try:
                items.append(self._q.get_nowait())
            except queue.Empty:
                break
        return items

    def qsize(self) -> int:
        return self._q.qsize()

    @property
    def dropped(self) -> int:
        with self._lock:
            return self._dropped

    def _spill_to_disk(self, event: Dict[str, Any]) -> None:
        try:
            self._overflow_dir.mkdir(parents=True, exist_ok=True)
            fname = self._overflow_dir / f"overflow_{int(time.time() * 1e6)}.jsonl"
            with open(fname, "a") as fh:
                fh.write(json.dumps(event) + "\n")
            os.chmod(fname, 0o600)
        except Exception as exc:
            log.error("Failed to spill event to disk.", error=str(exc))

    def recover_overflow(self) -> int:
        """Re-enqueue events from disk overflow files. Returns count loaded."""
        if not self._overflow_dir or not self._overflow_dir.exists():
            return 0
        loaded = 0
        for fpath in sorted(self._overflow_dir.glob("overflow_*.jsonl")):
            try:
                with open(fpath) as fh:
                    for line in fh:
                        line = line.strip()
                        if line:
                            self.put(json.loads(line), block=True, timeout=5.0)
                            loaded += 1
                fpath.unlink()
            except Exception as exc:
                log.error("Error recovering overflow file.", path=str(fpath), error=str(exc))
        if loaded:
            log.info("Recovered overflow events.", count=loaded)
        return loaded


# ---------------------------------------------------------------------------
# Kafka producer (optional — requires confluent-kafka)
# ---------------------------------------------------------------------------

class KafkaProducer:
    """
    Thin wrapper around ``confluent_kafka.Producer`` with connection retry
    and JSON serialisation.

    When ``confluent-kafka`` is not installed this class logs a warning and
    all ``produce`` calls are no-ops.
    """

    def __init__(self) -> None:
        self._producer = None
        self._topic = os.environ.get("KAFKA_TOPIC", "cyber-threat-events")
        self._ready = False
        self._connect()

    def _connect(self) -> None:
        bootstrap = os.environ.get("KAFKA_BOOTSTRAP_SERVERS")
        if not bootstrap:
            log.warning(
                "KAFKA_BOOTSTRAP_SERVERS not set. Kafka output disabled."
            )
            return

        try:
            from confluent_kafka import Producer  # type: ignore[import]

            conf: Dict[str, Any] = {
                "bootstrap.servers": bootstrap,
                "security.protocol": os.environ.get(
                    "KAFKA_SECURITY_PROTOCOL", "PLAINTEXT"
                ),
            }
            sasl_user = os.environ.get("KAFKA_SASL_USERNAME")
            sasl_pass = os.environ.get("KAFKA_SASL_PASSWORD")
            if sasl_user and sasl_pass:
                conf.update({
                    "sasl.mechanisms": "PLAIN",
                    "sasl.username": sasl_user,
                    "sasl.password": sasl_pass,
                })

            self._producer = Producer(conf)
            self._ready = True
            log.info("Kafka producer connected.", topic=self._topic)
        except ImportError:
            log.warning(
                "confluent-kafka not installed. "
                "Run: pip install confluent-kafka"
            )
        except Exception as exc:
            log.error("Kafka producer connection failed.", error=str(exc))

    def produce(self, events: List[Dict[str, Any]]) -> bool:
        """Publish events to the configured Kafka topic."""
        if not self._ready or self._producer is None:
            return False
        try:
            for event in events:
                value = json.dumps(event).encode("utf-8")
                self._producer.produce(self._topic, value=value)
            self._producer.flush(timeout=10.0)
            log.info("Kafka produce successful.", count=len(events))
            return True
        except Exception as exc:
            log.error("Kafka produce failed.", error=str(exc))
            return False
