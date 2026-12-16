@echo off
setlocal
set "ROOT=%~dp0"
set "VENV_PY=%ROOT%Backend\venv\Scripts\python.exe"
set "CLAMD_PATH=C:\Program Files\ClamAV\clamd.exe"
set "NEX_BACKEND_PID_FILE=%TEMP%\NexGuard_backend.pid"
set "NEX_CLAMD_PID_FILE=%TEMP%\NexGuard_clamd.pid"
set "NEX_BACKEND_PY=%VENV_PY%"
set "NEX_CLAMD_PATH=%CLAMD_PATH%"

powershell -NoProfile -ExecutionPolicy Bypass -Command "$stopped=$false; $f=$env:NEX_BACKEND_PID_FILE; if(Test-Path -LiteralPath $f){$id=[int](Get-Content -LiteralPath $f); $p=Get-CimInstance Win32_Process -Filter ('ProcessId='+$id) -ErrorAction SilentlyContinue; if($p -and $p.ExecutablePath -ieq $env:NEX_BACKEND_PY -and $p.CommandLine -match 'main.py'){Stop-Process -Id $id -Force -ErrorAction SilentlyContinue; Write-Host 'NexGuard backend stopped.'; $stopped=$true}; Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue}; $f=$env:NEX_CLAMD_PID_FILE; if(Test-Path -LiteralPath $f){$id=[int](Get-Content -LiteralPath $f); $p=Get-CimInstance Win32_Process -Filter ('ProcessId='+$id) -ErrorAction SilentlyContinue; if($p -and $p.ExecutablePath -ieq $env:NEX_CLAMD_PATH){Stop-Process -Id $id -Force -ErrorAction SilentlyContinue; Write-Host 'ClamAV started by NexGuard stopped.'; $stopped=$true}; Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue}; if(-not $stopped){Write-Host 'No NexGuard-managed backend or ClamAV process was running.'}"
