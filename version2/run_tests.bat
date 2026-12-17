@echo off
REM ============================================================================
REM Team 14 - Network Traffic Monitoring and Alert System
REM Test Suite Runner (All Python Tests)
REM ============================================================================

setlocal
cd /d "%~dp0"

set PYTHON_CMD=
IF EXIST ".venv\Scripts\python.exe" (
    set "PYTHON_CMD=.venv\Scripts\python.exe"
) ELSE (
    set "PYTHON_CMD=python"
)

set PYTHONPATH=%CD%;%CD%\e1_log_processing;%CD%\e3_e4_backend;%CD%\e2_threat_detection;%CD%\integration\contracts
echo Using Python: %PYTHON_CMD%

echo ============================================================================
echo 1/4 Running E1 Log Processing Tests...
echo ============================================================================
"%PYTHON_CMD%" -m pytest e1_log_processing\tests -v
IF ERRORLEVEL 1 exit /b 1

echo.
echo ============================================================================
echo 2/4 Running E2 Threat Detection Tests...
echo ============================================================================
"%PYTHON_CMD%" -m pytest e2_threat_detection\tests -v
IF ERRORLEVEL 1 exit /b 1

echo.
echo ============================================================================
echo 3/4 Running E3/E4 Backend Tests...
echo ============================================================================
"%PYTHON_CMD%" -m pytest e3_e4_backend\tests -q
IF ERRORLEVEL 1 exit /b 1

echo.
echo ============================================================================
echo 4/4 Running Integration Tests...
echo ============================================================================
"%PYTHON_CMD%" -m pytest integration -v
IF ERRORLEVEL 1 exit /b 1

echo.
echo ============================================================================
echo ALL TESTS PASSED SUCCESSFULLY!
echo ============================================================================

endlocal
