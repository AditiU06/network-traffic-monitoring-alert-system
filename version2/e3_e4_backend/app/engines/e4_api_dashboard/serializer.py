"""Turns database-style names (run_id) into the API's names (runId)."""
from __future__ import annotations

from typing import Any


def camel(name: str) -> str:
    """Convert a ``snake_case`` identifier to ``camelCase``."""
    head, *rest = name.split("_")
    return head + "".join(w.capitalize() for w in rest)


def camelize(value: Any) -> Any:
    """Recursively convert dictionary keys in ``value`` to ``camelCase``."""
    if isinstance(value, dict):
        return {camel(k): camelize(v) for k, v in value.items()}
    if isinstance(value, list):
        return [camelize(v) for v in value]
    return value
