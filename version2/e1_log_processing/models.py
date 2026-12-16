"""Data models and validation structures for Engine 1 (E1) Concurrent Log Processing."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class ParseErrorRecord:
    """Represents a single parsing or validation error in a Zeek log."""
    line_number: int
    raw_line: str
    error_category: str
    error_message: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "line_number": self.line_number,
            "raw_line": self.raw_line[:500],  # Avoid unbounded raw line payloads
            "error_category": self.error_category,
            "error_message": self.error_message,
        }


@dataclass
class BenchmarkResult:
    """Compute-only benchmark and resource measurement metrics for E1 on preloaded records."""
    record_count: int
    worker_count: int
    sequential_time_sec: float
    parallel_time_sec: float
    sequential_throughput_eps: float
    parallel_throughput_eps: float
    actual_speedup: Optional[float] = None
    valid_record_count: int = 0
    malformed_record_count: int = 0
    sequential_cpu_pct: Optional[float] = None
    parallel_cpu_pct: Optional[float] = None
    sequential_memory_mb: Optional[float] = None
    parallel_memory_mb: Optional[float] = None
    equivalence_status: str = "PASS"
    mismatch_count: int = 0
    mismatch_details: List[str] = field(default_factory=list)
    sequential_min_sec: Optional[float] = None
    sequential_max_sec: Optional[float] = None
    sequential_std_dev_sec: Optional[float] = None
    parallel_min_sec: Optional[float] = None
    parallel_max_sec: Optional[float] = None
    parallel_std_dev_sec: Optional[float] = None
    warmup_runs: int = 2
    measured_runs: int = 5
    benchmark_scope: str = "parsing_preloaded_records"
    cpu_metric_scope: str = "process_cpu_pct"
    memory_metric_scope: str = "total_process_peak_rss_mb"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "record_count": self.record_count,
            "valid_record_count": self.valid_record_count,
            "malformed_record_count": self.malformed_record_count,
            "worker_count": self.worker_count,
            "sequential_time_sec": round(self.sequential_time_sec, 6),
            "parallel_time_sec": round(self.parallel_time_sec, 6),
            "sequential_throughput_eps": round(self.sequential_throughput_eps, 2),
            "parallel_throughput_eps": round(self.parallel_throughput_eps, 2),
            "speedup_ratio": round(self.actual_speedup, 2) if self.actual_speedup is not None else None,
            "sequential_cpu_pct": self.sequential_cpu_pct,
            "parallel_cpu_pct": self.parallel_cpu_pct,
            "sequential_memory_mb": self.sequential_memory_mb,
            "parallel_memory_mb": self.parallel_memory_mb,
            "equivalence_status": self.equivalence_status,
            "mismatch_count": self.mismatch_count,
            "mismatch_details": self.mismatch_details[:10],
            "sequential_min_sec": self.sequential_min_sec,
            "sequential_max_sec": self.sequential_max_sec,
            "sequential_std_dev_sec": self.sequential_std_dev_sec,
            "parallel_min_sec": self.parallel_min_sec,
            "parallel_max_sec": self.parallel_max_sec,
            "parallel_std_dev_sec": self.parallel_std_dev_sec,
            "warmup_runs": self.warmup_runs,
            "measured_runs": self.measured_runs,
            "benchmark_scope": self.benchmark_scope,
            "cpu_metric_scope": self.cpu_metric_scope,
            "memory_metric_scope": self.memory_metric_scope,
        }
