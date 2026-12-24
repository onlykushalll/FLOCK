<#
================================================================================
 FLOCK uninstaller - thin wrapper around the agent's uninstall command.
 Refuses to run while any vault is still locked. Removes config, logs and
 scheduled tasks. Vault folders themselves are never touched.
================================================================================
#>
#requires -Version 5.1
$ErrorActionPreference = 'Stop'

$scriptPath = Join-Path $PSScriptRoot 'bin\flock.ps1'
if (-not (Test-Path -LiteralPath $scriptPath)) {
    Write-Error "flock.ps1 not found at $scriptPath"
    exit 1
}

$answer = Read-Host 'Uninstall FLOCK (config, logs, tasks)? Vault folders stay in place, unlocked. (y/N)'
if ($answer -notmatch '^[Yy]') {
    Write-Host 'Aborted.'
    exit 0
}

& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $scriptPath uninstall -Yes
exit $LASTEXITCODE
