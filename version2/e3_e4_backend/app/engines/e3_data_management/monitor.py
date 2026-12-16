"""Thread-safe read latency tracker for E3 queries."""
from __future__ import annotations

import threading
from typing import Any, Dict, List


class LatencyMonitor:
    """Remembers how long each read took. Target: mean under 50 ms."""

    TARGET_MS = 50.0

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._times: Dict[str, List[float]] = {}

    def record(self, name: str, ms: float) -> None:
        with self._lock:
            self._times.setdefault(name, []).append(ms)

    def report(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            return {
                name: {
                    "calls": len(samples),
                    "mean_ms": round(sum(samples) / len(samples), 2),
                    "max_ms": round(max(samples), 2),
                    "meets_target": sum(samples) / len(samples) < self.TARGET_MS,
                }
                for name, samples in self._times.items()
            }
