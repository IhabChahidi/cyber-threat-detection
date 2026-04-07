# detection/anomaly.py
"""
ML anomaly detection — baseline + deviation scoring (Item 27).

Uses only Python stdlib + optional numpy/scipy (no heavy ML frameworks).
When numpy is absent the engine falls back to pure-Python math.

Algorithm: per-field streaming z-score.
  1. Observe normal traffic during a *learning phase* (configurable window).
  2. For each new event compute the z-score of numeric feature values vs
     the running mean/stddev baseline.
  3. Events whose z-score exceeds ``threshold_sigma`` are flagged as anomalous.

Features extracted per event category:
  - process:        command_line length, pid delta from parent
  - authentication: events-per-source-ip in a rolling window
  - network:        packet size (if available)

The detector is designed for horizontal extension — add a new
``_extract_<category>`` method and it will be picked up automatically.
"""

from __future__ import annotations

import math
import time
from collections import defaultdict, deque
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

import structlog

log = structlog.get_logger()

_DEFAULT_THRESHOLD = 3.0   # sigma
_DEFAULT_MIN_SAMPLES = 30  # minimum samples before scoring starts
_WINDOW_SIZE = 1000        # rolling window for baseline


class _StreamStats:
    """Welford's online algorithm for running mean and variance."""

    def __init__(self, maxlen: int = _WINDOW_SIZE) -> None:
        self._buf: Deque[float] = deque(maxlen=maxlen)
        self._n = 0
        self._mean = 0.0
        self._M2 = 0.0

    def update(self, x: float) -> None:
        if len(self._buf) == self._buf.maxlen:
            # Remove oldest value from Welford state (approximate)
            old = self._buf[0]
            if self._n > 1:
                delta = old - self._mean
                self._mean -= delta / (self._n - 1)
                self._M2 -= delta * (old - self._mean)
                self._n -= 1
        self._buf.append(x)
        self._n += 1
        delta = x - self._mean
        self._mean += delta / self._n
        delta2 = x - self._mean
        self._M2 += delta * delta2

    @property
    def mean(self) -> float:
        return self._mean

    @property
    def stddev(self) -> float:
        if self._n < 2:
            return 0.0
        return math.sqrt(self._M2 / (self._n - 1))

    @property
    def count(self) -> int:
        return self._n

    def zscore(self, x: float) -> float:
        sd = self.stddev
        if sd == 0:
            # Zero variance baseline: any deviation is infinitely anomalous
            return 0.0 if x == self._mean else float("inf")
        return abs((x - self._mean) / sd)


class AnomalyDetector:
    """
    Streaming anomaly detector using per-feature z-score baselines.

    Args:
        threshold_sigma: Z-score above which an event is flagged (default 3.0).
        min_samples: Minimum observations before scoring begins (default 30).
    """

    def __init__(
        self,
        threshold_sigma: float = _DEFAULT_THRESHOLD,
        min_samples: int = _DEFAULT_MIN_SAMPLES,
    ) -> None:
        self._threshold = threshold_sigma
        self._min_samples = min_samples
        # {feature_name: _StreamStats}
        self._baselines: Dict[str, _StreamStats] = defaultdict(_StreamStats)
        # Rate counters: {key: [(timestamp, count), ...]}
        self._rate_windows: Dict[str, Deque[float]] = defaultdict(
            lambda: deque(maxlen=500)
        )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def observe(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Update baselines from ``event`` and score it for anomalies.

        The event is mutated in place: an ``anomaly`` key is added with
        score, flagged status, and the features that triggered the flag.

        Returns the mutated event.
        """
        features = self._extract_features(event)
        scores: Dict[str, float] = {}
        flagged_features: List[str] = []

        for name, value in features.items():
            stats = self._baselines[name]
            if stats.count >= self._min_samples:
                z = stats.zscore(value)
                scores[name] = round(z, 3)
                if z >= self._threshold:
                    flagged_features.append(name)
            stats.update(value)

        is_anomaly = len(flagged_features) > 0
        max_score = max(scores.values(), default=0.0)

        event["anomaly"] = {
            "is_anomaly": is_anomaly,
            "score": round(max_score, 3),
            "threshold_sigma": self._threshold,
            "flagged_features": flagged_features,
            "feature_scores": scores,
        }

        if is_anomaly:
            log.warning(
                "Anomaly detected.",
                score=max_score,
                features=flagged_features,
                timestamp=event.get("@timestamp"),
            )

        return event

    def observe_batch(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        return [self.observe(ev) for ev in events]

    def baseline_summary(self) -> Dict[str, Any]:
        """Return current baseline statistics for all tracked features."""
        return {
            name: {
                "count": s.count,
                "mean": round(s.mean, 4),
                "stddev": round(s.stddev, 4),
            }
            for name, s in self._baselines.items()
        }

    # ------------------------------------------------------------------
    # Feature extraction
    # ------------------------------------------------------------------

    def _extract_features(self, event: Dict[str, Any]) -> Dict[str, float]:
        features: Dict[str, float] = {}
        category = event.get("event", {}).get("category", "")

        extractor: Optional[Callable[[Dict[str, Any]], Dict[str, float]]] = getattr(
            self, f"_extract_{category}", None
        )
        if extractor:
            features.update(extractor(event))

        # Universal features
        msg = event.get("message", "")
        features["message_length"] = float(len(msg))
        features["hour_of_day"] = float(time.localtime().tm_hour)

        return features

    def _extract_process(self, event: Dict[str, Any]) -> Dict[str, float]:
        proc = event.get("process", {})
        cmd = proc.get("command_line", "") or ""
        pid = proc.get("pid") or 0
        ppid = proc.get("parent", {}).get("pid") or 0
        return {
            "cmd_length": float(len(cmd)),
            "pid_value": float(pid),
            "pid_ppid_delta": float(abs(pid - ppid)) if ppid else 0.0,
        }

    def _extract_authentication(self, event: Dict[str, Any]) -> Dict[str, float]:
        src_ip = event.get("source", {}).get("ip", "")
        now = time.time()
        window_key = f"auth_rate_{src_ip}"
        win = self._rate_windows[window_key]
        # Keep only last 60 s
        while win and now - win[0] > 60.0:
            win.popleft()
        win.append(now)
        return {"auth_rate_per_minute": float(len(win))}

    def _extract_network(self, event: Dict[str, Any]) -> Dict[str, float]:
        net = event.get("network", {})
        return {"packet_bytes": float(net.get("bytes", 0))}
