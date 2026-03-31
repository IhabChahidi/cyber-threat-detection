# pipeline/rate_limiter.py
"""
Rate limiting and backpressure (Item 23).

Provides a token-bucket rate limiter that caps how many events the pipeline
emits per second.  When the bucket is exhausted the caller either waits
(blocking mode) or receives a ``False`` from ``acquire``.

Also provides ``BatchThrottle`` which enforces a minimum interval between
output batches to avoid overwhelming downstream systems.
"""

from __future__ import annotations

import threading
import time
from typing import Optional

import structlog

log = structlog.get_logger()


class TokenBucket:
    """
    Thread-safe token-bucket rate limiter.

    Args:
        rate:     Tokens added per second (= maximum sustained throughput).
        capacity: Maximum burst size (peak tokens storable).
    """

    def __init__(self, rate: float, capacity: Optional[float] = None) -> None:
        if rate <= 0:
            raise ValueError("rate must be positive")
        self._rate = rate
        self._capacity = capacity if capacity is not None else rate
        self._tokens = self._capacity
        self._last_refill = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self, tokens: float = 1.0, block: bool = True, timeout: float = 5.0) -> bool:
        """
        Acquire ``tokens`` from the bucket.

        Args:
            tokens:  Number of tokens to consume (default 1).
            block:   When True, wait until tokens are available (up to ``timeout``).
            timeout: Maximum seconds to wait in blocking mode.

        Returns:
            True if tokens were acquired, False if timed out / non-blocking empty.
        """
        deadline = time.monotonic() + timeout
        while True:
            with self._lock:
                self._refill()
                if self._tokens >= tokens:
                    self._tokens -= tokens
                    return True
            if not block:
                return False
            if time.monotonic() >= deadline:
                log.warning(
                    "Rate limiter timeout.", tokens_requested=tokens, timeout=timeout
                )
                return False
            time.sleep(min(0.01, tokens / self._rate))

    def _refill(self) -> None:
        now = time.monotonic()
        elapsed = now - self._last_refill
        added = elapsed * self._rate
        self._tokens = min(self._capacity, self._tokens + added)
        self._last_refill = now

    @property
    def available(self) -> float:
        with self._lock:
            self._refill()
            return self._tokens


class BatchThrottle:
    """
    Enforce a minimum interval between output batches.

    Args:
        min_interval_seconds: Minimum seconds between ``wait()`` calls returning.
    """

    def __init__(self, min_interval_seconds: float = 1.0) -> None:
        self._min_interval = min_interval_seconds
        self._last_emit = 0.0
        self._lock = threading.Lock()

    def wait(self) -> None:
        """Block until enough time has passed since the last emit."""
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_emit
            if elapsed < self._min_interval:
                sleep_for = self._min_interval - elapsed
                time.sleep(sleep_for)
            self._last_emit = time.monotonic()

    def ready(self) -> bool:
        """Return True if enough time has elapsed (non-blocking check)."""
        with self._lock:
            return (time.monotonic() - self._last_emit) >= self._min_interval
