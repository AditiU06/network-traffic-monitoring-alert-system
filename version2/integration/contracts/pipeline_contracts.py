"""Shared Data Contracts and Schema Mappings across E1, E2, E3, and E4.

This module defines:
- Typed representations for E1 processed events and benchmark metrics.
- Enums for processing run statuses, execution modes, and transport protocols.
- Field mappings between E1 and E3, and between E3 and E2.
- Standardized error representations.
"""
from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Literal, Optional, Tuple
from pydantic import BaseModel, Field

try:
    from .event_contract import (
        CanonicalNetworkEvent,
        SCHEMA_VERSION,
        validate_canonical_event,
    )
except ImportError:
    from event_contract import (
        CanonicalNetworkEvent,
        SCHEMA_VERSION,
        validate_canonical_event,
    )


class RunStatus(str, Enum):
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class RunMode(str, Enum):
    SEQUENTIAL = "SEQUENTIAL"
    MULTITHREADED = "MULTITHREADED"
    BENCHMARK = "BENCHMARK"


class TransportProtocol(str, Enum):
    TCP = "tcp"
    UDP = "udp"
    ICMP = "icmp"


class E1ProcessedEvent(BaseModel):
    """Event output format emitted by E1 in JSON or NDJSON stream."""
    record_ordinal: int = Field(ge=0, description="0-based monotonic record index")
    timestamp: str = Field(description="ISO-8601 UTC timestamp")
    uid: Optional[str] = Field(default=None, description="Zeek unique connection identifier")
    source_ip: Optional[str] = None
    source_port: Optional[int] = Field(default=None, ge=0, le=65535)
    destination_ip: Optional[str] = None
    destination_port: Optional[int] = Field(default=None, ge=0, le=65535)
    protocol: Optional[str] = Field(default=None, description="Transport protocol (e.g. tcp, udp, icmp)")
    service: Optional[str] = None
    duration: Optional[float] = Field(default=None, ge=0.0)
    orig_bytes: Optional[int] = Field(default=None, ge=0)
    resp_bytes: Optional[int] = Field(default=None, ge=0)
    conn_state: Optional[str] = None
    history: Optional[str] = None
    orig_pkts: Optional[int] = Field(default=None, ge=0)
    resp_pkts: Optional[int] = Field(default=None, ge=0)
    icmp_type: Optional[int] = Field(default=None, ge=0, le=255)
    icmp_code: Optional[int] = Field(default=None, ge=0, le=255)

    # Calculated enrichment fields from E1 log processor
    total_bytes: Optional[int] = Field(default=None, ge=0)
    total_packets: Optional[int] = Field(default=None, ge=0)
    bytes_per_packet: Optional[float] = Field(default=None, ge=0.0)
    orig_to_resp_ratio: Optional[float] = Field(default=None, ge=0.0)

    # Multi-format Zeek log indicators
    log_source: Optional[str] = Field(default="conn")
    weird_name: Optional[str] = None
    notice_type: Optional[str] = None
    percent_lost: Optional[float] = None
    acks: Optional[int] = None
    attributes: Dict[str, Any] = Field(default_factory=dict)


class E1BenchmarkMetrics(BaseModel):
    """Benchmark metrics contract matching the Python E1 benchmark output."""
    record_count: int = Field(ge=1)
    valid_record_count: int = Field(default=0, ge=0)
    malformed_record_count: int = Field(default=0, ge=0)
    worker_count: int = Field(ge=1, le=16)
    sequential_time_sec: float = Field(ge=0.0)
    parallel_time_sec: float = Field(ge=0.0)
    sequential_throughput_eps: float = Field(ge=0.0)
    parallel_throughput_eps: float = Field(ge=0.0)
    speedup_ratio: Optional[float] = Field(default=None, ge=0.0)
    sequential_cpu_pct: Optional[float] = Field(default=None, ge=0.0)
    parallel_cpu_pct: Optional[float] = Field(default=None, ge=0.0)
    sequential_memory_mb: Optional[float] = Field(default=None, ge=0.0, description="Total process peak RSS in MiB")
    parallel_memory_mb: Optional[float] = Field(default=None, ge=0.0, description="Total process peak RSS in MiB")
    equivalence_status: Literal["PASS", "FAIL"] = "PASS"
    mismatch_count: int = Field(default=0, ge=0)
    warmup_runs: int = Field(default=2, ge=0)
    measured_runs: int = Field(default=5, ge=1)
    benchmark_scope: str = Field(default="parsing_preloaded_records")


class ErrorDetails(BaseModel):
    code: str
    message: str
    details: Optional[Dict[str, Any]] = None


class StandardErrorResponse(BaseModel):
    error: ErrorDetails


def e1_to_e3_event(e1_dict: Dict[str, Any], run_id: str) -> Dict[str, Any]:
    """Transforms an E1 processed event dict into an E3 database record dictionary

    via the CanonicalNetworkEvent contract, preserving record_ordinal, source-specific
    attributes, and all connection metrics without data loss.
    """
    canonical = CanonicalNetworkEvent.from_e1_event(e1_dict, run_id)
    return canonical.to_e3_dict()


def e1_benchmark_to_e3_performance(
    benchmark_metrics: Dict[str, Any],
    run_id: str,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Transforms Python E1 benchmark metrics into E3 `performance_metric` rows and `benchmark_comparison`."""
    seq_time_sec = float(benchmark_metrics.get("sequential_time_sec", 0.0))
    mt_time_sec = float(benchmark_metrics.get("parallel_time_sec", 0.0))
    workers = int(benchmark_metrics.get("worker_count", 1))

    metrics = [
        {
            "execution_mode": "SEQUENTIAL",
            "worker_count": 1,
            "execution_time_sec": max(seq_time_sec, 1e-9),
            "throughput_rec_sec": float(benchmark_metrics.get("sequential_throughput_eps", 0.0)),
            "cpu_usage_pct": benchmark_metrics.get("sequential_cpu_pct"),
            "peak_memory_mb": benchmark_metrics.get("sequential_memory_mb"),
        },
        {
            "execution_mode": "MULTITHREADED",
            "worker_count": workers,
            "execution_time_sec": max(mt_time_sec, 1e-9),
            "throughput_rec_sec": float(benchmark_metrics.get("parallel_throughput_eps", 0.0)),
            "cpu_usage_pct": benchmark_metrics.get("parallel_cpu_pct"),
            "peak_memory_mb": benchmark_metrics.get("parallel_memory_mb"),
        },
    ]

    eq_status = str(benchmark_metrics.get("equivalence_status", "PASS")).upper()
    if eq_status not in ("PASS", "FAIL"):
        eq_status = "FAIL"
    mismatch_count = int(benchmark_metrics.get("mismatch_count", 0 if eq_status == "PASS" else 1))
    speedup = benchmark_metrics.get("speedup_ratio")
    if speedup is None and mt_time_sec > 0:
        speedup = round(seq_time_sec / mt_time_sec, 2)

    comparison = {
        "speedup_ratio": speedup,
        "equivalence_status": eq_status,
        "mismatch_count": mismatch_count,
    }

    return metrics, comparison


def e3_to_e2_event(e3_dict: Dict[str, Any]) -> Dict[str, Any]:
    """Pass-through mapper ensuring event fields from E3 are compatible with E2 normalizer aliases,

    retaining record_ordinal and source-specific attributes.
    """
    canonical = CanonicalNetworkEvent.from_e3_dict(e3_dict)
    return canonical.to_e2_dict()
