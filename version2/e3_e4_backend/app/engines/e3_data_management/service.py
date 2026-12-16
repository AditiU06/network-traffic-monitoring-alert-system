"""The one object other engines talk to. E1, E2 and E4 never see SQL or the database file."""
from __future__ import annotations

import sqlite3
import threading
import time
import uuid
from collections import deque
from typing import Any, Callable, Dict, List, Optional, Tuple

from app.database.db import get_connection, init_db
from . import reader, writer
from .monitor import LatencyMonitor


def _is_busy(ex: BaseException) -> bool:
    return isinstance(ex, sqlite3.OperationalError) and ("locked" in str(ex) or "busy" in str(ex))


class DataManagementService:
    """Thread-safe persistence facade for E1, E2, and E4 over SQLite."""

    def __init__(self, db_path: str = "network_monitor.db", busy_timeout: float = 5.0) -> None:
        if db_path == ":memory:":
            raise ValueError("use a file path: every thread opens its own connection")
        self.db_path = db_path
        self.busy_timeout = busy_timeout
        self._local = threading.local()          # one connection per thread (a tiny connection pool)
        self._write_lock = threading.Lock()      # one writer at a time inside this process
        self.retry_buffer: deque = deque()       # batches that could not be written yet
        self.monitor = LatencyMonitor()
        init_db(self._conn())

    @staticmethod
    def new_id() -> str:
        return str(uuid.uuid4())

    def _conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = self._local.conn = get_connection(self.db_path, self.busy_timeout)
        return conn

    def _write(self, fn: Callable[..., Any], *args: Any, **kw: Any) -> Any:
        with self._write_lock:
            return fn(self._conn(), *args, **kw)

    def _read(self, fn: Callable[..., Any], *args: Any, **kw: Any) -> Any:
        start_time = time.perf_counter()
        try:
            return fn(self._conn(), *args, **kw)
        finally:
            self.monitor.record(fn.__name__, (time.perf_counter() - start_time) * 1000)

    # ----- called by E1 -----
    def save_processing_run(self, run: Dict[str, Any]) -> str:
        return self._write(writer.save_processing_run, run)

    def save_parse_errors(self, run_id: str, errors: List[Dict[str, Any]]) -> int:
        return self._write(writer.save_parse_errors, run_id, errors)

    def save_performance_results(
        self,
        run_id: str,
        metrics: List[Dict[str, Any]],
        comparison: Optional[Dict[str, Any]] = None,
    ) -> None:
        return self._write(writer.save_performance_results, run_id, metrics, comparison)

    def insert_events_batch(self, run_id: str, events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Returns {inserted, rejected, status}. If the database stays busy, the batch waits in
        the retry buffer (status QUEUED) and flush_retry_buffer() tries again later."""
        return self._buffered("events", writer.insert_events_batch, run_id, events)

    # ----- called by E2 -----
    def get_events_for_detection(
        self,
        run_id: str,
        limit: int = 1000,
        offset: int = 0,
        cursor: Optional[Any] = None,
    ) -> List[Dict[str, Any]]:
        return self._read(reader.get_events_for_detection, run_id, limit, offset=offset, cursor=cursor)

    def mark_events_evaluated(self, event_ids: List[str]) -> int:
        return self._write(writer.mark_events_evaluated, event_ids)

    def save_alerts(self, alerts: List[Dict[str, Any]]) -> Dict[str, Any]:
        return self._buffered("alerts", writer.insert_alerts_batch, alerts)

    # ----- called by E4 -----
    def search_events(self, **filters: Any) -> Dict[str, Any]:
        return self._read(reader.search_events, **filters)

    def search_alerts(self, **filters: Any) -> Dict[str, Any]:
        return self._read(reader.search_alerts, **filters)

    def get_alert(self, alert_id: str) -> Dict[str, Any]:
        return self._read(reader.get_alert, alert_id)

    def update_alert_status(
        self,
        alert_id: str,
        status: str,
        user_id: Optional[int] = None,
    ) -> Dict[str, Any]:
        return self._write(writer.update_alert_status, alert_id, status, user_id)

    def get_run(self, run_id: str) -> Dict[str, Any]:
        return self._read(reader.get_run, run_id)

    def list_runs(self, page: int = 1, size: int = 50) -> Dict[str, Any]:
        return self._read(reader.list_runs, page, size)

    def get_performance_results(self, run_id: str) -> Dict[str, Any]:
        return self._read(reader.get_performance_results, run_id)

    def get_dashboard_summary(self, run_id: Optional[str] = None) -> Dict[str, Any]:
        return self._read(reader.get_dashboard_summary, run_id)

    def list_benchmarks(self, page: int = 1, size: int = 20) -> Dict[str, Any]:
        return self._read(reader.list_benchmarks, page, size)

    def get_session_user(self, token_hash: str) -> Optional[Dict[str, Any]]:
        return self._read(reader.get_session_user, token_hash)

    # ----- login data -----
    def create_user(self, *args: Any, **kwargs: Any) -> int:
        return self._write(writer.create_user, *args, **kwargs)

    def get_user_by_username(self, username: str) -> Optional[Dict[str, Any]]:
        return self._read(reader.get_user_by_username, username)

    def create_session(self, *args: Any, **kwargs: Any) -> None:
        return self._write(writer.create_session, *args, **kwargs)

    def revoke_session(self, session_id: str) -> bool:
        return self._write(writer.revoke_session, session_id)

    # ----- retry buffer -----
    def _buffered(self, kind: str, fn: Callable[..., Any], *args: Any) -> Dict[str, Any]:
        try:
            return self._write(fn, *args)
        except sqlite3.OperationalError as ex:
            if not _is_busy(ex):
                raise
            self.retry_buffer.append((kind, fn, args))
            return {"inserted": 0, "rejected": 0, "status": "QUEUED"}

    def flush_retry_buffer(self) -> List[Dict[str, Any]]:
        """Try every waiting batch again. Anything still busy goes back into the buffer."""
        results: List[Dict[str, Any]] = []
        for _ in range(len(self.retry_buffer)):
            kind, fn, args = self.retry_buffer.popleft()
            results.append(self._buffered(kind, fn, *args))
        return results
