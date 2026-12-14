"""Runtime port interfaces for cross-engine orchestration."""
from __future__ import annotations

from pathlib import Path


class PipelineRunner:
    """Interface that E4 expects from an orchestration or log-processing runner."""

    def start(self, run_id: str, log_path: Path, mode: str, threads: int) -> None:
        """Start processing ``log_path`` for ``run_id`` using ``mode`` and ``threads``."""
        raise NotImplementedError
