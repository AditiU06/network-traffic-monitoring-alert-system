"""Interface and stand-in runner for handing processing runs from E4 to E1.

In production, ``PipelineCoordinator`` (``integration.orchestration``) implements
``PipelineRunner`` (defined in ``integration.contracts.ports``). ``DemoProcessor`` is
retained as an explicit stand-in when testing the E4 API/dashboard in isolation.
"""
from __future__ import annotations

import logging
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Optional, TypeVar

_workspace_root = Path(__file__).resolve().parents[4]
if _workspace_root.exists() and str(_workspace_root) not in sys.path:
    sys.path.insert(0, str(_workspace_root))

from integration.contracts.ports import PipelineRunner

T = TypeVar("T")

log = logging.getLogger("e4.processor")


def _parse_optional(value: Optional[str], cast: Callable[[str], T]) -> Optional[T]:
    return None if value is None or value in ("-", "(empty)", "") else cast(value)


class DemoProcessor(PipelineRunner):
    """Explicit stand-in runner for isolated E4 testing without E1/E2."""

    def __init__(self, service: Any) -> None:
        self.service = service

    def start(self, run_id: str, log_path: Path, mode: str, threads: int) -> None:
        threading.Thread(target=self._work, args=(run_id, log_path, mode, threads), daemon=True).start()

    def _work(self, run_id: str, log_path: Path, mode: str, threads: int) -> None:
        svc = self.service
        start_time = time.perf_counter()
        run = svc.get_run(run_id)
        run_args = {k: run[k] for k in ("run_id", "initiated_by", "file_name", "log_type", "run_mode", "started_at")}
        fields, batch, errors, valid, bad = [], [], [], 0, 0
        try:
            with open(log_path, encoding="utf-8", errors="replace") as fh:
                for line_num, line in enumerate(fh, 1):
                    line = line.rstrip("\n")
                    if line.startswith("#fields"):
                        fields = line.split("\t")[1:]
                    elif line.startswith("#") or not line:
                        continue
                    else:
                        parts = line.split("\t")
                        try:
                            if len(parts) != len(fields):
                                raise ValueError("wrong number of fields")
                            row = dict(zip(fields, parts))
                            batch.append(dict(
                                event_id=f"{run_id}-{line_num}",
                                event_timestamp=float(row["ts"]),
                                source_ip=row["id.orig_h"],
                                source_port=_parse_optional(row.get("id.orig_p"), int),
                                destination_ip=row["id.resp_h"],
                                destination_port=_parse_optional(row.get("id.resp_p"), int),
                                protocol=_parse_optional(row.get("proto"), str),
                                service=_parse_optional(row.get("service"), str),
                                duration=_parse_optional(row.get("duration"), float),
                                orig_bytes=_parse_optional(row.get("orig_bytes"), int),
                                resp_bytes=_parse_optional(row.get("resp_bytes"), int),
                                conn_state=_parse_optional(row.get("conn_state"), str),
                                orig_pkts=_parse_optional(row.get("orig_pkts"), int),
                                resp_pkts=_parse_optional(row.get("resp_pkts"), int),
                            ))
                            valid += 1
                        except (ValueError, KeyError) as ex:
                            bad += 1
                            errors.append(dict(line_number=line_num, error_type="MALFORMED_ROW", error_message=str(ex)))
                    if len(batch) >= 1000:
                        svc.insert_events_batch(run_id, batch)
                        batch = []
            if batch:
                svc.insert_events_batch(run_id, batch)
            if errors:
                svc.save_parse_errors(run_id, errors[:1000])
            secs = max(time.perf_counter() - start_time, 1e-9)
            svc.save_performance_results(run_id, [dict(
                execution_mode="MULTITHREADED" if mode == "MULTITHREADED" else "SEQUENTIAL",
                worker_count=threads if mode == "MULTITHREADED" else 1,
                execution_time_sec=secs,
                throughput_rec_sec=valid / secs,
            )])
            svc.save_processing_run({
                **run_args,
                "status": "COMPLETED",
                "input_count": valid + bad,
                "valid_count": valid,
                "malformed_count": bad,
                "completed_at": time.time(),
            })
        except Exception:
            log.exception("run %s failed", run_id)      # details stay in the server log
            svc.save_processing_run({**run_args, "status": "FAILED"})
