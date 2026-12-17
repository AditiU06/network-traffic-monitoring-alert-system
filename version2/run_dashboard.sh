#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

PYTHON_BIN="python3"
if [ -d ".venv/bin" ]; then
    PYTHON_BIN=".venv/bin/python"
fi

echo "Starting Team 14 Network Traffic Monitoring and Alert System..."
echo "Target Pipeline: E4 Dashboard -> PipelineCoordinator -> E1 -> E3 -> E2 -> E3 -> E4"
echo "Dashboard will be available at: http://127.0.0.1:8000"
echo ""

export PYTHONPATH="$PWD:$PWD/e1_log_processing:$PWD/e3_e4_backend:$PWD/e2_threat_detection:$PWD/integration/contracts${PYTHONPATH:+:$PYTHONPATH}"

exec "$PYTHON_BIN" e3_e4_backend/main.py
