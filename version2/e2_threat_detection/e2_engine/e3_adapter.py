"""Adapter connecting E2Engine to Engine 3's DataManagementService.

Translates E2's E3Interface methods into calls on E3's DataManagementService:
- get_run_status(run_id) -> e3.get_run(run_id)["status"]
- fetch_events(run_id, cursor, limit) -> e3.get_events_for_detection(run_id, limit, cursor)
- save_alerts(alerts) -> transforms to E3's schema and calls e3.save_alerts() with retry/busy protection
- mark_run_evaluated(run_id, summary) -> e3.mark_events_evaluated()
"""
from __future__ import annotations

import sqlite3
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

# Ensure version2 root and E3 backend package root are on sys.path
_workspace_root = Path(__file__).resolve().parent.parent.parent
_backend_root = _workspace_root / "e3_e4_backend"
for _p in (_workspace_root, _backend_root):
    if _p.exists() and str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from e2_engine.e3_interface import E3Interface, EventPage, SaveResult
from integration.contracts import e3_to_e2_event


class E3ServiceAdapter(E3Interface):
    """Bridges E2 to Team 14's DataManagementService with robust retry & alert loss prevention."""

    def __init__(self, service_or_db_path: Any):
        if isinstance(service_or_db_path, str):
            from app.engines.e3_data_management.service import DataManagementService
            self.service = DataManagementService(service_or_db_path)
        else:
            self.service = service_or_db_path

        self._evaluated_event_ids: List[str] = []
        self._seen_event_ids: Set[str] = set()

    def get_run_status(self, run_id: str) -> str:
        try:
            run = self.service.get_run(run_id)
            status = run.get("status", "UNKNOWN")
            return status
        except Exception:
            return "UNKNOWN"

    def fetch_events(self, run_id: str, cursor: Optional[Any] = None, limit: int = 5000) -> EventPage:
        # E3's get_events_for_detection returns unevaluated events ordered by timestamp, event_id
        raw_events = self.service.get_events_for_detection(run_id, limit=limit, cursor=cursor)
        for ev in raw_events:
            eid = str(ev.get("event_id"))
            if eid and eid not in self._seen_event_ids:
                self._seen_event_ids.add(eid)
                self._evaluated_event_ids.append(eid)

        # If fetched fewer than limit, there are no more pages
        if len(raw_events) < limit:
            next_cursor = None
        else:
            last_ev = raw_events[-1]
            next_cursor = (last_ev["event_timestamp"], str(last_ev["event_id"]))

        canonical_events = [e3_to_e2_event(ev) for ev in raw_events]
        return EventPage(events=canonical_events, next_cursor=next_cursor)

    def save_alerts(self, alerts: List[Dict[str, Any]]) -> SaveResult:
        if not alerts:
            return SaveResult(inserted=0, duplicates=0)

        formatted_alerts = []
        for a in alerts:
            rule_code = a.get("rule_id") or a.get("rule_code") or a.get("alert_type") or "UNKNOWN_RULE"
            source_ip = a.get("source_ip")
            destination_ip = a.get("destination_ip")
            affected_ip = source_ip or destination_ip or a.get("affected_ip") or None
            detected_at = a.get("detected_at")
            event_time = a.get("event_time")
            window_start = a.get("window_start")
            if window_start is None:
                window_start = event_time if event_time is not None else detected_at

            formatted_alerts.append({
                "alert_id": a["alert_id"],
                "run_id": a["run_id"],
                "severity": str(a.get("severity", "LOW")).upper(),
                "rule_code": rule_code,
                "affected_ip": affected_ip,
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "source_port": a.get("source_port"),
                "destination_port": a.get("destination_port"),
                "priority": a.get("priority"),
                "window_start": window_start,
                "detected_at": detected_at,
                "description": a.get("description", ""),
                "related_event_ids": [str(x) for x in a.get("related_event_ids", [])],
                "suppression_count": a.get("suppression_count", 0),
            })

        res = self.service.save_alerts(formatted_alerts)

        # Handle SQLite busy / queued condition: do not falsely report alerts as saved!
        if isinstance(res, dict) and res.get("status") == "QUEUED":
            # Attempt to flush buffered batch with retry backoff
            flushed_successfully = False
            for _ in range(5):
                time.sleep(0.05)
                flush_results = self.service.flush_retry_buffer()
                if len(self.service.retry_buffer) == 0:
                    flushed_successfully = True
                    inserted = sum(r.get("inserted", 0) for r in flush_results if isinstance(r, dict))
                    suppressed = sum(r.get("suppressed", 0) for r in flush_results if isinstance(r, dict))
                    rejected = sum(r.get("rejected", 0) for r in flush_results if isinstance(r, dict))
                    return SaveResult(inserted=inserted, duplicates=suppressed, rejected=rejected)

            if not flushed_successfully:
                # If still queued, raise an error so E2 retains pending alerts rather than dropping them!
                raise sqlite3.OperationalError("E3 database busy: alert batch could not be committed (queued in buffer)")

        inserted = res.get("inserted", 0)
        duplicates = res.get("suppressed", 0)
        rejected = res.get("rejected", 0)
        return SaveResult(inserted=inserted, duplicates=duplicates, rejected=rejected)

    def mark_run_evaluated(self, run_id: str, summary: Dict[str, Any]) -> None:
        if self._evaluated_event_ids:
            self.service.mark_events_evaluated(self._evaluated_event_ids)
            self._evaluated_event_ids.clear()
            self._seen_event_ids.clear()
