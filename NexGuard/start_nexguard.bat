@echo off
setlocal
title NexGuard Backend
chcp 65001 >nul
set "ROOT=%~dp0"
set "BACKEND=%ROOT%Backend"
set "VENV=%BACKEND%\venv"
set "VENV_PY=%VENV%\Scripts\python.exe"
set "CLAM_DIR=C:\Program Files\ClamAV"
set "CLAMD=%CLAM_DIR%\clamd.exe"
set "CLAMD_CONF=%CLAM_DIR%\clamd.conf"
set "CLAMD_PID_FILE=%TEMP%\NexGuard_clamd.pid"
set "CLAMD_STDOUT=%TEMP%\NexGuard_clamd.out.log"
set "CLAMD_STDERR=%TEMP%\NexGuard_clamd.err.log"
set "BACKEND_PID_FILE=%TEMP%\NexGuard_backend.pid"
set "NEX_CLAMD_PATH=%CLAMD%"
set "NEX_CLAMD_DIR=%CLAM_DIR%"
set "NEX_CLAMD_CONF=%CLAMD_CONF%"
set "NEX_CLAMD_STDOUT=%CLAMD_STDOUT%"
set "NEX_CLAMD_STDERR=%CLAMD_STDERR%"
set "NEX_PID_FILE=%CLAMD_PID_FILE%"
set "NEX_BACKEND_PY=%VENV_PY%"
set "NEX_BACKEND_DIR=%BACKEND%"
set "NEX_BACKEND_PID_FILE=%BACKEND_PID_FILE%"

if not exist "%BACKEND%\main.py" (
    echo ERROR: NexGuard Backend folder was not found.
    exit /b 1
)

if not exist "%CLAMD%" (
    echo WARNING: ClamAV was not found at "%CLAMD%". Scans will use available basic checks.
    goto :clam_ready
)

call :check_clamd
if not errorlevel 1 (
    echo ClamAV is already ready on TCP port 3310.
    goto :clam_ready
)

echo Starting ClamAV minimized...
if exist "%CLAMD_CONF%" (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "$p=Start-Process -FilePath $env:NEX_CLAMD_PATH -ArgumentList '--foreground --config-file clamd.conf' -WorkingDirectory $env:NEX_CLAMD_DIR -WindowStyle Minimized -PassThru -RedirectStandardOutput $env:NEX_CLAMD_STDOUT -RedirectStandardError $env:NEX_CLAMD_STDERR; $p.Id | Set-Content -LiteralPath $env:NEX_PID_FILE"
) else (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "$p=Start-Process -FilePath $env:NEX_CLAMD_PATH -ArgumentList '--foreground' -WorkingDirectory $env:NEX_CLAMD_DIR -WindowStyle Minimized -PassThru -RedirectStandardOutput $env:NEX_CLAMD_STDOUT -RedirectStandardError $env:NEX_CLAMD_STDERR; $p.Id | Set-Content -LiteralPath $env:NEX_PID_FILE"
)
if errorlevel 1 (
    echo WARNING: ClamAV daemon could not be started. NexGuard will continue and use clamscan fallback if available.
    goto :clam_ready
)

for /l %%i in (1,1,30) do (
    call :check_clamd
    if not errorlevel 1 goto :clam_ready
    timeout /t 1 /nobreak >nul
)
echo WARNING: ClamAV daemon did not become ready on port 3310 within 30 seconds.
echo NexGuard will continue and use clamscan fallback if available.
if exist "%CLAMD_STDERR%" type "%CLAMD_STDERR%"
if exist "%CLAMD_STDOUT%" type "%CLAMD_STDOUT%"
if exist "%CLAMD_PID_FILE%" powershell -NoProfile -Command "$id=[int](Get-Content -LiteralPath $env:NEX_PID_FILE); Stop-Process -Id $id -Force -ErrorAction SilentlyContinue; Remove-Item -LiteralPath $env:NEX_PID_FILE -Force -ErrorAction SilentlyContinue"
goto :clam_ready

:clam_ready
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
    echo ERROR: Flask or Waitress is missing. Fix: .\venv\Scripts\python.exe -m pip install -r requirements.txt
    exit /b 1
)
"%VENV_PY%" -c "import yara" >nul 2>nul
if errorlevel 1 (
    echo WARNING: YARA is unavailable. Fix: .\venv\Scripts\python.exe -m pip install -r requirements.txt
) else (
    echo Flask, Waitress, and YARA are ready.
)

powershell -NoProfile -Command "try{$h=Invoke-RestMethod -Uri 'http://127.0.0.1:8000/api/health' -TimeoutSec 2; if($h.status -eq 'ok'){exit 0}; exit 1}catch{exit 1}" >nul 2>nul
if not errorlevel 1 (
    echo NexGuard is already running at http://127.0.0.1:8000.
    if /i not "%NEXGUARD_OPEN_BROWSER%"=="0" start "" "http://127.0.0.1:8000/"
    exit /b 0
)

powershell -NoProfile -ExecutionPolicy Bypass -Command "$p=Start-Process -FilePath $env:NEX_BACKEND_PY -ArgumentList 'main.py' -WorkingDirectory $env:NEX_BACKEND_DIR -NoNewWindow -PassThru; $p.Id | Set-Content -LiteralPath $env:NEX_BACKEND_PID_FILE; $ready=$false; for($i=0;$i -lt 30;$i++){try{$h=Invoke-RestMethod -Uri 'http://127.0.0.1:8000/api/health' -TimeoutSec 1; if($h.status -eq 'ok'){$ready=$true;break}}catch{}; Start-Sleep -Seconds 1}; if(-not $ready){Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; Remove-Item -LiteralPath $env:NEX_BACKEND_PID_FILE -Force -ErrorAction SilentlyContinue; Write-Error 'NexGuard backend did not become ready on port 8000.'; exit 1}; Write-Host 'NexGuard ready at http://127.0.0.1:8000 — close this window to stop.'; if($env:NEXGUARD_OPEN_BROWSER -ne '0'){Start-Process 'http://127.0.0.1:8000/'}; Wait-Process -Id $p.Id; Remove-Item -LiteralPath $env:NEX_BACKEND_PID_FILE -Force -ErrorAction SilentlyContinue"
exit /b %errorlevel%

:check_clamd
powershell -NoProfile -Command "$c=New-Object Net.Sockets.TcpClient; try{$c.ReceiveTimeout=1500; $c.Connect('127.0.0.1',3310); $s=$c.GetStream(); $b=[Text.Encoding]::ASCII.GetBytes('zPING'+[char]0); $s.Write($b,0,$b.Length); $r=New-Object byte[] 64; $n=$s.Read($r,0,$r.Length); if([Text.Encoding]::ASCII.GetString($r,0,$n) -match 'PONG'){exit 0}; exit 1}catch{exit 1}finally{if($c){$c.Close()}}" >nul 2>nul
if errorlevel 1 exit /b 1
exit /b 0
