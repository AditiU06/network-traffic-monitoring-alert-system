from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass
class EventPage:
    events: list
    next_cursor: object = None


@dataclass
class SaveResult:
    inserted: int
    duplicates: int = 0
    rejected: int = 0


class E3Interface(ABC):

    @abstractmethod
    def get_run_status(self, run_id):
        pass

    @abstractmethod
    def fetch_events(self, run_id, cursor=None, limit=5000):
        pass

    @abstractmethod
    def save_alerts(self, alerts):
        pass

    def mark_run_evaluated(self, run_id, summary):
        pass


class InMemoryE3(E3Interface):

    def __init__(self):
        self.events = {}
        self.status = {}
        self.alerts = {}
        self.evaluated = {}

    def add_events(self, run_id, events, status="COMPLETED"):
        self.events.setdefault(run_id, []).extend(events)
        self.status[run_id] = status

    def get_run_status(self, run_id):
        return self.status.get(run_id, "UNKNOWN")

    def fetch_events(self, run_id, cursor=None, limit=5000):
        data = self.events.get(run_id, [])
        start = cursor or 0
        end = start + limit
        return EventPage(data[start:end], end if end < len(data) else None)

    def save_alerts(self, alerts):
        inserted = 0
        duplicates = 0
        for alert in alerts:
            if alert["alert_id"] in self.alerts:
                duplicates += 1
            else:
                self.alerts[alert["alert_id"]] = alert
                inserted += 1
        return SaveResult(inserted, duplicates)

    def mark_run_evaluated(self, run_id, summary):
        self.evaluated[run_id] = summary
