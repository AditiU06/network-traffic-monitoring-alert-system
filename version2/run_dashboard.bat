@echo off
REM ============================================================================
REM Team 14 - Network Traffic Monitoring and Alert System
REM Application Launcher (E4 Dashboard + Backend)
REM ============================================================================

setlocal
cd /d "%~dp0"

set PYTHON_CMD=
IF EXIST ".venv\Scripts\python.exe" (
    set "PYTHON_CMD=.venv\Scripts\python.exe"
) ELSE (
    set "PYTHON_CMD=python"
)

echo Starting Team 14 Network Traffic Monitoring and Alert System...
echo Target Pipeline: E4 Dashboard -^> PipelineCoordinator -^> E1 -^> E3 -^> E2 -^> E3 -^> E4
echo Dashboard will be available at: http://127.0.0.1:8000
echo Using Python: %PYTHON_CMD%
echo.

set PYTHONPATH=%CD%;%CD%\e1_log_processing;%CD%\e3_e4_backend;%CD%\e2_threat_detection;%CD%\integration\contracts
"%PYTHON_CMD%" e3_e4_backend\main.py

endlocal
