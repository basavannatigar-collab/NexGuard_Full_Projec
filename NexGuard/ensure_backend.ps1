$ErrorActionPreference = 'Stop'
$backend = Join-Path $PSScriptRoot 'Backend'
$launcher = Join-Path $PSScriptRoot 'start_nexguard.bat'
$url = 'http://127.0.0.1:8000/api/health'
$outLog = Join-Path $env:TEMP 'NexGuard_vscode_start.out.log'
$errLog = Join-Path $env:TEMP 'NexGuard_vscode_start.err.log'

function Test-NexGuardReady {
    try {
        $health = Invoke-RestMethod -Uri $url -TimeoutSec 2
        $expectsMail = (-not [string]::IsNullOrWhiteSpace($env:SMTP_USER)) -and (-not [string]::IsNullOrWhiteSpace($env:SMTP_APP))
        if (-not $expectsMail) {
            $envFile = Join-Path $backend '.env'
            if (Test-Path -LiteralPath $envFile) {
                $expectsMail = (Select-String -Path $envFile -Pattern '^SMTP_USER=\s*[^#\s].+' -Quiet) -and
                    (Select-String -Path $envFile -Pattern '^SMTP_APP=\s*[^#\s].+' -Quiet)
            }
        }

        $baseReady = ($health.status -eq 'ok') -and ($null -ne $health.capabilities) -and ($health.scanPolicyVersion -eq 3) -and ($health.authPolicyVersion -eq 3) -and ($null -eq $health.engines.clamav)
        return $baseReady -and ((-not $expectsMail) -or [bool]$health.mail.configured)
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

# Suppress the launcher's browser because VS Code opens the app after this task succeeds.
$env:NEXGUARD_OPEN_BROWSER = '0'
Remove-Item -LiteralPath $outLog, $errLog -Force -ErrorAction SilentlyContinue
$cmdArgs = '/d /c call "' + $launcher + '"'
$process = Start-Process -FilePath $env:ComSpec -ArgumentList $cmdArgs -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -PassThru -RedirectStandardOutput $outLog -RedirectStandardError $errLog

for ($attempt = 0; $attempt -lt 75; $attempt++) {
    Start-Sleep -Seconds 1
    if (Test-NexGuardReady) {
        Write-Host 'NexGuard backend is ready at http://127.0.0.1:8000.'
        Write-Host 'YARA and optional reputation-provider availability is shown by /api/health.'
        exit 0
    }
    $process.Refresh()
    if ($process.HasExited) { break }
}

Write-Host 'NexGuard did not become ready. Startup output:'
if (Test-Path -LiteralPath $outLog) { Get-Content -LiteralPath $outLog -Tail 60 }
if (Test-Path -LiteralPath $errLog) { Get-Content -LiteralPath $errLog -Tail 60 }
throw 'Backend startup failed. Check the messages above, then run NexGuard: Start backend from VS Code tasks to retry.'
