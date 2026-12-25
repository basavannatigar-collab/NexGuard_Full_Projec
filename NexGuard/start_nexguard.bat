@echo off
setlocal
title NexGuard Backend
chcp 65001 >nul
set "ROOT=%~dp0"
set "BACKEND=%ROOT%Backend"
set "VENV=%BACKEND%\venv"
set "VENV_PY=%VENV%\Scripts\python.exe"
set "BACKEND_PID_FILE=%TEMP%\NexGuard_backend.pid"
set "NEX_BACKEND_PY=%VENV_PY%"
set "NEX_BACKEND_DIR=%BACKEND%"
set "NEX_BACKEND_PID_FILE=%BACKEND_PID_FILE%"

if not exist "%BACKEND%\main.py" (
    echo ERROR: NexGuard Backend folder was not found.
    exit /b 1
)

if not exist "%VENV_PY%" (
    echo First run: creating Python 3.12 environment...
    py -3.12 -m venv "%VENV%"
    if errorlevel 1 (
        echo ERROR: Python 3.12 is required. Install Python 3.12 with the py launcher and run this file again.
        exit /b 1
    )
    echo First run: installing backend requirements...
    "%VENV_PY%" -m pip install -r "%BACKEND%\requirements.txt"
    if errorlevel 1 (
        echo ERROR: Package installation failed. Check your internet connection and retry.
        exit /b 1
    )
)

"%VENV_PY%" -c "import flask, waitress" >nul 2>nul
if errorlevel 1 (
    python -c "import flask, waitress" >nul 2>nul
    if not errorlevel 1 (
        echo Using system Python ^(Flask and Waitress found^).
        set "VENV_PY=python"
        set "NEX_BACKEND_PY=python"
    ) else (
        echo ERROR: Flask or Waitress is missing. Fix: .\venv\Scripts\python.exe -m pip install -r requirements.txt
        exit /b 1
    )
)
"%VENV_PY%" -c "import yara" >nul 2>nul
if errorlevel 1 (
    echo WARNING: YARA is unavailable. Fix: .\venv\Scripts\python.exe -m pip install -r requirements.txt
) else (
    echo Flask, Waitress, and YARA are ready.
)

powershell -NoProfile -Command "$expectsMail=(-not [string]::IsNullOrWhiteSpace($env:SMTP_USER)) -and (-not [string]::IsNullOrWhiteSpace($env:SMTP_APP)); if(-not $expectsMail -and (Test-Path (Join-Path $env:NEX_BACKEND_DIR '.env'))){$f=Join-Path $env:NEX_BACKEND_DIR '.env'; $expectsMail=( (Select-String -Path $f -Pattern '^SMTP_USER=\s*[^#\s].+' -Quiet) -and (Select-String -Path $f -Pattern '^SMTP_APP=\s*[^#\s].+' -Quiet) )}; try{$h=Invoke-RestMethod -Uri 'http://127.0.0.1:8000/api/health' -TimeoutSec 2; if($h.status -eq 'ok' -and $null -ne $h.capabilities -and $h.scanPolicyVersion -eq 3 -and $h.authPolicyVersion -eq 3 -and $null -eq $h.engines.clamav -and ([bool]$h.mail.configured -eq [bool]$expectsMail)){exit 0}}catch{}; exit 1" >nul 2>nul
if not errorlevel 1 (
    echo NexGuard current scanner is already running at http://127.0.0.1:8000.
    if /i not "%NEXGUARD_OPEN_BROWSER%"=="0" start "" "http://127.0.0.1:8000/"
    exit /b 0
)

call "%ROOT%stop_nexguard.bat"
powershell -NoProfile -Command "$deadline=(Get-Date).AddSeconds(10); while((Get-NetTCPConnection -LocalPort 8000 -State Listen -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline){Start-Sleep -Milliseconds 250}; if(Get-NetTCPConnection -LocalPort 8000 -State Listen -ErrorAction SilentlyContinue){exit 2}; exit 0" >nul 2>nul
if errorlevel 1 (
    echo ERROR: Port 8000 is still used by a process NexGuard cannot safely restart.
    echo Stop that backend process, then run this launcher again.
    exit /b 1
)

powershell -NoProfile -ExecutionPolicy Bypass -Command "$p=Start-Process -FilePath $env:NEX_BACKEND_PY -ArgumentList 'main.py' -WorkingDirectory $env:NEX_BACKEND_DIR -NoNewWindow -PassThru; $p.Id | Set-Content -LiteralPath $env:NEX_BACKEND_PID_FILE; $ready=$false; for($i=0;$i -lt 30;$i++){try{$h=Invoke-RestMethod -Uri 'http://127.0.0.1:8000/api/health' -TimeoutSec 1; if($h.status -eq 'ok' -and $h.scanPolicyVersion -eq 3 -and $h.authPolicyVersion -eq 3 -and $null -eq $h.engines.clamav){$ready=$true;break}}catch{}; Start-Sleep -Seconds 1}; if(-not $ready){Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; Remove-Item -LiteralPath $env:NEX_BACKEND_PID_FILE -Force -ErrorAction SilentlyContinue; Write-Error 'Updated NexGuard backend did not become ready on port 8000.'; exit 1}; Write-Host 'NexGuard current scanner ready at http://127.0.0.1:8000 — close this window to stop.'; if($env:NEXGUARD_OPEN_BROWSER -ne '0'){Start-Process 'http://127.0.0.1:8000/'}; Wait-Process -Id $p.Id; Remove-Item -LiteralPath $env:NEX_BACKEND_PID_FILE -Force -ErrorAction SilentlyContinue"
exit /b %errorlevel%
