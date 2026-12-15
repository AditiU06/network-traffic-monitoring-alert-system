"""Cooldown-based duplicate suppression (FR-05). Hash map: (rule_id, key) -> last alert time.

Uses *event* time (not wall clock) so results do not depend on how fast E2 runs.
"""
from __future__ import annotations

from typing import Any, Dict, Optional, Tuple


class CooldownManager:
    """Tracks per-(rule, key) cooldown windows using event timestamps."""

    def __init__(self, default_cooldown_sec: float) -> None:
        self.default_cooldown_sec = default_cooldown_sec
        self._last_alert_ts: Dict[Tuple[str, Any], float] = {}
        self.suppressed_per_key: Dict[Tuple[str, Any], int] = {}

    def check_and_record(
        self,
        rule_id: str,
        ip: Optional[str],
        ts: float,
        cooldown: Optional[float] = None,
        key_values: Optional[Tuple[Any, ...]] = None,
    ) -> bool:
        """Return True and record ``ts`` if not in cooldown; otherwise increment suppression count."""
        cooldown_sec = self.default_cooldown_sec if cooldown is None else cooldown
        if key_values is not None:
            key: Tuple[str, Any] = (rule_id, tuple("-" if val is None else str(val) for val in key_values))
        else:
            key = (rule_id, ip or "-")
        last_ts = self._last_alert_ts.get(key)
        if last_ts is not None and ts - last_ts < cooldown_sec:
            self.suppressed_per_key[key] = self.suppressed_per_key.get(key, 0) + 1
            return False
        self._last_alert_ts[key] = ts
        return True

    def prune(self, now_ts: float, max_cooldown: float) -> None:
        """Evict cooldown entries older than ``max_cooldown`` relative to ``now_ts``."""
        expired = [key for key, ts in self._last_alert_ts.items() if now_ts - ts > max_cooldown]
        for key in expired:
            del self._last_alert_ts[key]
