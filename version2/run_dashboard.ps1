# ============================================================================
# Team 14 - Network Traffic Monitoring and Alert System
# Application Launcher (PowerShell)
# ============================================================================

$WorkspaceRoot = $PSScriptRoot
Set-Location -Path $WorkspaceRoot

$PythonExe = Join-Path $WorkspaceRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    $PythonExe = "python"
}

Write-Host "Starting Team 14 Network Traffic Monitoring and Alert System..." -ForegroundColor Green
Write-Host "Target Pipeline: E4 Dashboard -> PipelineCoordinator -> E1 -> E3 -> E2 -> E3 -> E4" -ForegroundColor Cyan
Write-Host "Dashboard will be available at: http://127.0.0.1:8000" -ForegroundColor Yellow

$env:PYTHONPATH = "$WorkspaceRoot;$WorkspaceRoot\e1_log_processing;$WorkspaceRoot\e3_e4_backend;$WorkspaceRoot\e2_threat_detection;$WorkspaceRoot\integration\contracts"
& $PythonExe (Join-Path $WorkspaceRoot "e3_e4_backend\main.py")
