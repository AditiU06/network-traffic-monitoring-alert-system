#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

PYTHON_BIN="python3"
if [ -d ".venv/bin" ]; then
    PYTHON_BIN=".venv/bin/python"
fi

export PYTHONPATH="$PWD:$PWD/e3_e4_backend:$PWD/e2_threat_detection:$PWD/integration/contracts${PYTHONPATH:+:$PYTHONPATH}"

exec "$PYTHON_BIN" e3_e4_backend/seed_demo.py "$@"
