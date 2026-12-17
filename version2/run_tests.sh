#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

PYTHON_BIN="python3"
if [ -d ".venv/bin" ]; then
    PYTHON_BIN=".venv/bin/python"
fi

export PYTHONPATH="$PWD:$PWD/e1_log_processing:$PWD/e3_e4_backend:$PWD/e2_threat_detection:$PWD/integration/contracts${PYTHONPATH:+:$PYTHONPATH}"

echo "============================================================================"
echo "1/4 Running E1 Log Processing Tests..."
echo "============================================================================"
"$PYTHON_BIN" -m pytest e1_log_processing/tests -v

echo ""
echo "============================================================================"
echo "2/4 Running E2 Threat Detection Tests..."
echo "============================================================================"
"$PYTHON_BIN" -m pytest e2_threat_detection/tests -v

echo ""
echo "============================================================================"
echo "3/4 Running E3/E4 Backend Tests..."
echo "============================================================================"
"$PYTHON_BIN" -m pytest e3_e4_backend/tests -q

echo ""
echo "============================================================================"
echo "4/4 Running Integration Tests..."
echo "============================================================================"
"$PYTHON_BIN" -m pytest integration -v

echo ""
echo "============================================================================"
echo "ALL TESTS PASSED SUCCESSFULLY!"
echo "============================================================================"
