"""Start the API and dashboard:  python main.py   then open http://127.0.0.1:8000"""
from __future__ import annotations

import os
import sys
from pathlib import Path

# Ensure workspace root and all engines are on sys.path
_backend_root = Path(__file__).resolve().parent
_workspace_root = _backend_root.parent
_e1_root = _workspace_root / "e1_log_processing"
_e2_root = _workspace_root / "e2_threat_detection"
_contracts_root = _workspace_root / "integration" / "contracts"

for p in (_backend_root, _workspace_root, _e1_root, _e2_root, _contracts_root):
    if p.exists() and str(p) not in sys.path:
        sys.path.insert(0, str(p))

from app.engines.e3_data_management import DataManagementService
from app.engines.e4_api_dashboard import create_app
from integration.orchestration import PipelineCoordinator

_default_db = str(_workspace_root / "network_monitor.db")
_default_logs = str(_workspace_root / "logs")

service = DataManagementService(os.environ.get("E3_DB", _default_db))
coordinator = PipelineCoordinator(service)
app = create_app(service, log_dir=os.environ.get("LOG_DIR", _default_logs), processor=coordinator)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000)
