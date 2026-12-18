$ErrorActionPreference = 'Stop'
$backendPython = Join-Path $PSScriptRoot 'Backend\venv\Scripts\python.exe'
$pidFile = Join-Path $env:TEMP 'NexGuard_backend.pid'
$roots = @()

if (Test-Path -LiteralPath $pidFile) {
    try {
        $recordedId = [int](Get-Content -LiteralPath $pidFile -Raw)
        $recorded = Get-CimInstance Win32_Process -Filter "ProcessId=$recordedId" -ErrorAction SilentlyContinue
        if ($recorded -and $recorded.ExecutablePath -ieq $backendPython -and $recorded.CommandLine -match '(^|\s)main\.py(\s|$)') {
            $roots += $recorded
        }
    } catch {
        Write-Host 'Ignoring an invalid NexGuard PID file.'
    }
    Remove-Item -LiteralPath $pidFile -Force -ErrorAction SilentlyContinue
}

# Also find a NexGuard server started directly by the IDE, which has no PID file.
if (-not $roots) {
    $roots = @(Get-CimInstance Win32_Process | Where-Object {
        $_.ExecutablePath -ieq $backendPython -and $_.CommandLine -match '(^|\s)main\.py(\s|$)'
    })
}

$stopped = $false
foreach ($root in $roots) {
    $children = @(Get-CimInstance Win32_Process | Where-Object {
        $_.ParentProcessId -eq $root.ProcessId -and
        $_.ExecutablePath -match '\\pythonw?\.exe$' -and
        $_.CommandLine -match '(^|\s)main\.py(\s|$)'
    })
    foreach ($child in $children) {
        Stop-Process -Id $child.ProcessId -Force -ErrorAction SilentlyContinue
    }
    Stop-Process -Id $root.ProcessId -Force -ErrorAction SilentlyContinue
    $stopped = $true
}

if ($stopped) {
    Write-Host 'NexGuard backend stopped.'
} else {
    Write-Host 'No NexGuard backend from this project environment was running.'
}
