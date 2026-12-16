"""Interface contract between Engine 2 (E2) and Engine 3 (E3).

Defines `E3Interface` (implemented by `E3ServiceAdapter` for real SQLite persistence)
and `InMemoryE3` (in-memory stand-in used by isolated unit tests and CLI demos).
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional


@dataclass
class EventPage:
    events: List[Dict[str, Any]]
    next_cursor: Optional[Any] = None      # None = no more pages


@dataclass
class SaveResult:
    inserted: int
    duplicates: int = 0                    # alert_ids E3 already had (ignored, not an error)
    rejected: int = 0                      # alerts rejected by E3 validation/constraints


class E3Interface(ABC):
    """Minimum storage interface required by E2Engine."""

    @abstractmethod
    def get_run_status(self, run_id: str) -> str:
        """Return run status (e.g. 'COMPLETED') for ``run_id``."""

    @abstractmethod
    def fetch_events(self, run_id: str, cursor: Optional[Any] = None, limit: int = 5000) -> EventPage:
        """Fetch parsed events of one run, page by page (cursor=None for the first page)."""

    @abstractmethod
    def save_alerts(self, alerts: List[Dict[str, Any]]) -> SaveResult:
        """Store alerts idempotently on alert_id; raise on failure so E2 retries."""

    def mark_run_evaluated(self, run_id: str, summary: Dict[str, Any]) -> None:
        """Optional hook to record that E2 finished evaluating ``run_id``."""


class InMemoryE3(E3Interface):
    """In-memory stand-in for E3 used by unit tests and offline CLI demos."""

    def __init__(self) -> None:
        self.events: Dict[str, List[Dict[str, Any]]] = {}
        self.status: Dict[str, str] = {}
        self.alerts: Dict[str, Dict[str, Any]] = {}
        self.evaluated: Dict[str, Dict[str, Any]] = {}

    def add_events(self, run_id: str, events: Iterable[Dict[str, Any]], status: str = "COMPLETED") -> None:
        self.events.setdefault(run_id, []).extend(events)
        self.status[run_id] = status

    def get_run_status(self, run_id: str) -> str:
        return self.status.get(run_id, "UNKNOWN")

    def fetch_events(self, run_id: str, cursor: Optional[Any] = None, limit: int = 5000) -> EventPage:
        data = self.events.get(run_id, [])
        start = cursor or 0
        end = start + limit
        return EventPage(data[start:end], end if end < len(data) else None)

    def save_alerts(self, alerts: List[Dict[str, Any]]) -> SaveResult:
        inserted = 0
        duplicates = 0
        for alert in alerts:
            if alert["alert_id"] in self.alerts:
                duplicates += 1
            else:
                self.alerts[alert["alert_id"]] = alert
                inserted += 1
        return SaveResult(inserted, duplicates)

    def mark_run_evaluated(self, run_id: str, summary: Dict[str, Any]) -> None:
        self.evaluated[run_id] = summary
