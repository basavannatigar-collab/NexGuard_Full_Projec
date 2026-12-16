$launcher = Join-Path $PSScriptRoot 'start_nexguard.bat'
if (-not (Test-Path -LiteralPath $launcher)) {
    Write-Error 'start_nexguard.bat was not found.'
    exit 1
}
& $launcher
exit $LASTEXITCODE
