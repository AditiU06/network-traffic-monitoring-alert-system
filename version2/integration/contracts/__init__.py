"""Contracts package for cross-engine communication across E1, E2, E3, and E4."""
from .event_contract import (
    CanonicalNetworkEvent,
    SCHEMA_VERSION,
    validate_canonical_event,
)
from .ports import PipelineRunner
from .pipeline_contracts import (
    RunStatus,
    RunMode,
    TransportProtocol,
    E1ProcessedEvent,
    E1BenchmarkMetrics,
    ErrorDetails,
    StandardErrorResponse,
    e1_to_e3_event,
    e1_benchmark_to_e3_performance,
    e3_to_e2_event,
)

__all__ = [
    "CanonicalNetworkEvent",
    "SCHEMA_VERSION",
    "validate_canonical_event",
    "RunStatus",
    "RunMode",
    "TransportProtocol",
    "PipelineRunner",
    "E1ProcessedEvent",
    "E1BenchmarkMetrics",
    "ErrorDetails",
    "StandardErrorResponse",
    "e1_to_e3_event",
    "e1_benchmark_to_e3_performance",
    "e3_to_e2_event",
]
