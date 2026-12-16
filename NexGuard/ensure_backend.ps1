$ErrorActionPreference = 'Stop'
$backend = Join-Path $PSScriptRoot 'Backend'
$launcher = Join-Path $PSScriptRoot 'start_nexguard.bat'
$url = 'http://127.0.0.1:8000/api/health'
$outLog = Join-Path $env:TEMP 'NexGuard_vscode_start.out.log'
$errLog = Join-Path $env:TEMP 'NexGuard_vscode_start.err.log'

function Test-NexGuardReady {
    try {
        $health = Invoke-RestMethod -Uri $url -TimeoutSec 2
        return $health.status -eq 'ok'
    } catch {
        return $false
    }
}

if (Test-NexGuardReady) {
    Write-Host 'NexGuard backend is already ready at http://127.0.0.1:8000.'
    exit 0
}

if (-not (Test-Path -LiteralPath $launcher)) {
    throw "NexGuard launcher missing: $launcher"
}

# The launcher starts ClamAV (when installed), then the backend. Suppress its
# own browser launch because VS Code will launch Chrome after this task succeeds.
$env:NEXGUARD_OPEN_BROWSER = '0'
Remove-Item -LiteralPath $outLog, $errLog -Force -ErrorAction SilentlyContinue
$cmdArgs = '/d /c call "' + $launcher + '"'
$process = Start-Process -FilePath $env:ComSpec -ArgumentList $cmdArgs -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -PassThru -RedirectStandardOutput $outLog -RedirectStandardError $errLog

for ($attempt = 0; $attempt -lt 75; $attempt++) {
    Start-Sleep -Seconds 1
    if (Test-NexGuardReady) {
        Write-Host 'NexGuard backend is ready at http://127.0.0.1:8000.'
        Write-Host 'ClamAV and YARA availability is shown by /api/health.'
        exit 0
    }
    $process.Refresh()
    if ($process.HasExited) { break }
}

Write-Host 'NexGuard did not become ready. Startup output:'
if (Test-Path -LiteralPath $outLog) { Get-Content -LiteralPath $outLog -Tail 60 }
if (Test-Path -LiteralPath $errLog) { Get-Content -LiteralPath $errLog -Tail 60 }
throw 'Backend startup failed. Check the messages above, then run NexGuard: Start backend from VS Code tasks to retry.'
