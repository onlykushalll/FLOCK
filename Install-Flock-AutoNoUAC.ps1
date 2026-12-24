[CmdletBinding()]
param(
    [switch]$Uninstall,
    [switch]$AddDefenderExclusion,
    [switch]$NoLaunch,
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$TaskName    = 'FLOCK Guard'
$ProgramFilesDir = if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess -and $env:ProgramW6432) {
    $env:ProgramW6432
} else {
    [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
}
$ProgramDataDir = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
$SystemDir      = [Environment]::GetFolderPath([Environment+SpecialFolder]::System)
$IcaclsExe      = Join-Path $SystemDir 'icacls.exe'
$InstallDir     = Join-Path $ProgramFilesDir 'FLOCK'
$InstallExe     = Join-Path $InstallDir 'flock.exe'
$DataDir        = Join-Path $ProgramDataDir 'FLOCK'
$SrcExe         = Join-Path $PSScriptRoot 'native\flock.exe'
$RunKeyPath     = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$RunValNames    = @('FlockNotes', 'FLOCKGuard')

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-NotReparsePoint([string]$PathToCheck) {
    if (Test-Path -LiteralPath $PathToCheck) {
        $item = Get-Item -LiteralPath $PathToCheck -Force
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing to operate on reparse point / junction / symlink: $PathToCheck"
        }
    }
}

function Test-PendingRecovery {
    $paths = @(
        (Join-Path $DataDir 'shield-recovery.txt'),
        (Join-Path $DataDir 'shield-recovery.tmp'),
        (Join-Path $env:LOCALAPPDATA 'FLOCK\shield-recovery.txt'),
        (Join-Path $env:LOCALAPPDATA 'FLOCK\shield-recovery.tmp'),
        (Join-Path $env:LOCALAPPDATA 'FLOCK\shield-proto-recovery.txt'),
        (Join-Path $env:LOCALAPPDATA 'FLOCK\shield-proto-recovery.tmp')
    )
    foreach ($p in $paths) {
        if (Test-Path -LiteralPath $p) {
            return $p
        }
    }
    return $null
}

function Harden-AdminDirAcl([string]$PathToLock, [switch]$AdminOnly) {
    $parent = Split-Path -Parent $PathToLock
    if ($parent) {
        Assert-NotReparsePoint $parent
    }
    Assert-NotReparsePoint $PathToLock
    if (-not (Test-Path -LiteralPath $PathToLock)) {
        New-Item -ItemType Directory -Path $PathToLock -Force | Out-Null
    }
    Assert-NotReparsePoint $PathToLock
    # Take ownership to BUILTIN\Administrators first (S-1-5-32-544) so pre-created dirs cannot retain attacker WRITE_DAC.
    & $IcaclsExe $PathToLock /setowner '*S-1-5-32-544' /L /Q | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to set owner on $PathToLock (icacls exit $LASTEXITCODE)"
    }
    # Locale-independent SIDs:
    #   S-1-5-18     = NT AUTHORITY\SYSTEM (Full)
    #   S-1-5-32-544 = BUILTIN\Administrators (Full)
    #   S-1-5-32-545 = BUILTIN\Users (Read & Execute only on Program Files\FLOCK; omitted on ProgramData\FLOCK)
    if ($AdminOnly) {
        & $IcaclsExe $PathToLock /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /L /Q | Out-Null
    } else {
        & $IcaclsExe $PathToLock /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' /L /Q | Out-Null
    }
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to apply hardened ACLs to $PathToLock (icacls exit $LASTEXITCODE)"
    }
    Get-ChildItem -LiteralPath $PathToLock -Force -ErrorAction SilentlyContinue | ForEach-Object {
        Assert-NotReparsePoint $_.FullName
        & $IcaclsExe $_.FullName /setowner '*S-1-5-32-544' /L /Q | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to set owner on child $($_.FullName) (icacls exit $LASTEXITCODE)"
        }
        & $IcaclsExe $_.FullName /reset /L /Q | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to reset ACL on child $($_.FullName) (icacls exit $LASTEXITCODE)"
        }
    }
}

function Stop-FlockProcesses([string[]]$MatchPaths) {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue | Out-Null
    }
    $normalized = $MatchPaths | Where-Object { $_ } | ForEach-Object { [System.IO.Path]::GetFullPath($_).ToLowerInvariant() }
    # Signal any unlocked running tray instance to exit cleanly (avoids WM_CLOSE hide-to-tray stall).
    $signalExe = $MatchPaths | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -First 1
    if ($signalExe) {
        try { & $signalExe --stop-tray 2>$null | Out-Null } catch {}
        Start-Sleep -Milliseconds 350
    }
    $procs = Get-CimInstance Win32_Process -Filter "Name='flock.exe'" -ErrorAction SilentlyContinue
    foreach ($wp in $procs) {
        if (-not $wp.ExecutablePath) { continue }
        $ep = [System.IO.Path]::GetFullPath($wp.ExecutablePath).ToLowerInvariant()
        if ($normalized -contains $ep) {
            $pObj = Get-Process -Id $wp.ProcessId -ErrorAction SilentlyContinue
            if ($null -ne $pObj) {
                if (-not $pObj.WaitForExit(1500)) {
                    Stop-Process -Id $wp.ProcessId -Force -ErrorAction SilentlyContinue
                    $null = $pObj.WaitForExit(3000)
                }
            }
        }
    }
    Start-Sleep -Milliseconds 350
}

function Remove-ObsoleteRunKeys {
    foreach ($name in $RunValNames) {
        if (Get-ItemProperty -Path $RunKeyPath -Name $name -ErrorAction SilentlyContinue) {
            Remove-ItemProperty -Path $RunKeyPath -Name $name -ErrorAction SilentlyContinue
            Write-Host "Removed obsolete HKCU Run entry: $name" -ForegroundColor Yellow
        }
    }
}

if (-not (Test-IsAdmin)) {
    Write-Error @"
Administrator elevation is required once to install FLOCK into C:\Program Files\FLOCK and register the No-UAC Scheduled Task.
Run this in an elevated PowerShell window:
  powershell -NoProfile -ExecutionPolicy Bypass -File "$PSCommandPath"$(if ($Uninstall) { ' -Uninstall' })$(if ($AddDefenderExclusion) { ' -AddDefenderExclusion' })
"@
    exit 1
}

$pending = Test-PendingRecovery
if ($pending -and -not $Force) {
    Write-Error "Active Shield recovery file detected ($pending). Unlock Shield first (or pass --cleanup while elevated) before installing/uninstalling."
    exit 2
}

if ($Uninstall) {
    Write-Host "=== Uninstalling FLOCK Auto No-UAC ===" -ForegroundColor Cyan
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue | Out-Null
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "Removed Scheduled Task: $TaskName" -ForegroundColor Green
    }
    Remove-ObsoleteRunKeys
    Stop-FlockProcesses -MatchPaths @($InstallExe)
    if (Test-Path -LiteralPath $InstallDir) {
        Assert-NotReparsePoint $InstallDir
        $resolved = (Resolve-Path -LiteralPath $InstallDir).Path.TrimEnd('\')
        $expected = [System.IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
        if ($resolved.Equals($expected, [System.StringComparison]::OrdinalIgnoreCase)) {
            Remove-Item -LiteralPath $InstallDir -Recurse -Force
            Write-Host "Removed protected directory: $InstallDir" -ForegroundColor Green
        }
    }
    $StartMenuDir = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonPrograms)) 'Flock Notes'
    if (Test-Path -LiteralPath $StartMenuDir) {
        Remove-Item -LiteralPath $StartMenuDir -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "Removed Start Menu shortcut folder: $StartMenuDir" -ForegroundColor Green
    }
    foreach ($rk in @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\flock.exe',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\FlockNotes'
    )) {
        if (Test-Path -LiteralPath $rk) {
            Remove-Item -LiteralPath $rk -Recurse -Force -ErrorAction SilentlyContinue
            Write-Host "Removed registry key: $rk" -ForegroundColor Green
        }
    }
    Write-Host "User vault data in %LOCALAPPDATA%\FLOCK was preserved untouched." -ForegroundColor Gray
    exit 0
}

Write-Host "=== Installing FLOCK Auto No-UAC (Protected Program Files + Task Scheduler) ===" -ForegroundColor Cyan
if (-not (Test-Path -LiteralPath $SrcExe -PathType Leaf)) {
    throw "Source binary not found: $SrcExe"
}
Assert-NotReparsePoint $SrcExe

$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$interactiveUser = (Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).UserName
if ($interactiveUser -and -not $interactiveUser.Equals($currentUser, [System.StringComparison]::OrdinalIgnoreCase)) {
    Write-Warning "Over-the-shoulder UAC detected: elevated token is '$currentUser' while interactive desktop user is '$interactiveUser'. The Scheduled Task, HKCU Run cleanup, and LOCALAPPDATA recovery checks apply to '$currentUser'."
}

Write-Host "[1/6] Hardening target directories and staging single locked copy..."
Harden-AdminDirAcl -PathToLock $InstallDir
Harden-AdminDirAcl -PathToLock $DataDir -AdminOnly
Assert-NotReparsePoint $InstallExe

$StageExe = Join-Path $InstallDir ("flock.stage." + [guid]::NewGuid().ToString('N') + ".exe")
try {
    Copy-Item -LiteralPath $SrcExe -Destination $StageExe -Force
    Assert-NotReparsePoint $StageExe
    & $IcaclsExe $StageExe /setowner '*S-1-5-32-544' /L /Q | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to set owner on staged binary (icacls exit $LASTEXITCODE)"
    }
    & $IcaclsExe $StageExe /reset /L /Q | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to reset inherited ACL on $StageExe (icacls exit $LASTEXITCODE)"
    }
    $stageHash = (Get-FileHash -LiteralPath $StageExe -Algorithm SHA256).Hash

    Write-Host "[2/6] Running pre-install self-tests on hardened staged copy..."
    & $StageExe selftest
    if ($LASTEXITCODE -ne 0) {
        throw "Pre-install selftest failed (exit $LASTEXITCODE)"
    }
    & $StageExe shield-selftest
    if ($LASTEXITCODE -ne 0) {
        throw "Pre-install shield-selftest failed (exit $LASTEXITCODE)"
    }

    Write-Host "[3/6] Stopping existing FLOCK tray process (if any) and swapping atomically..."
    Stop-FlockProcesses -MatchPaths @($SrcExe, $InstallExe)
    $stageHashAfter = (Get-FileHash -LiteralPath $StageExe -Algorithm SHA256).Hash
    if ($stageHashAfter -ne $stageHash) {
        throw "Staged binary SHA-256 changed during self-test! before=$stageHash after=$stageHashAfter"
    }
    Assert-NotReparsePoint $InstallExe
    $bakExe = Join-Path $InstallDir ("flock.old." + [guid]::NewGuid().ToString('N') + ".exe")
    $swapped = $false
    for ($try = 1; $try -le 6; $try++) {
        try {
            if (Test-Path -LiteralPath $InstallExe) {
                [System.IO.File]::Replace($StageExe, $InstallExe, $bakExe, $true)
            } else {
                [System.IO.File]::Move($StageExe, $InstallExe)
            }
            $swapped = $true
            break
        } catch {
            if ($try -eq 6) {
                # Fallback: rename old exe aside, then move staged copy into place.
                if ((Test-Path -LiteralPath $InstallExe) -and -not (Test-Path -LiteralPath $bakExe)) {
                    try {
                        [System.IO.File]::Move($InstallExe, $bakExe)
                        [System.IO.File]::Move($StageExe, $InstallExe)
                        $swapped = $true
                        break
                    } catch {
                        if ((Test-Path -LiteralPath $bakExe) -and -not (Test-Path -LiteralPath $InstallExe)) {
                            [System.IO.File]::Move($bakExe, $InstallExe)
                        }
                        throw
                    }
                }
                throw
            }
            Start-Sleep -Milliseconds 450
        }
    }
    if (Test-Path -LiteralPath $bakExe) {
        Remove-Item -LiteralPath $bakExe -Force -ErrorAction SilentlyContinue
    }
    if (-not $swapped) {
        throw "Failed to atomically swap $StageExe into $InstallExe"
    }
    $dstHash = (Get-FileHash -LiteralPath $InstallExe -Algorithm SHA256).Hash
    if ($stageHash -ne $dstHash) {
        throw "SHA-256 verification mismatch after atomic install! stage=$stageHash dst=$dstHash"
    }
    Write-Host "      Verified SHA-256: $dstHash" -ForegroundColor Green
} finally {
    if (Test-Path -LiteralPath $StageExe) {
        Remove-Item -LiteralPath $StageExe -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "[4/6] Registering Scheduled Task '$TaskName' (AtLogOn, Highest, Interactive, No-UAC)..."
$action    = New-ScheduledTaskAction -Execute $InstallExe -Argument '--tray' -WorkingDirectory $InstallDir
$trigger   = New-ScheduledTaskTrigger -AtLogOn -User $currentUser
$trigger.Delay = 'PT2S'
$principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType Interactive -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -MultipleInstances IgnoreNew `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -StartWhenAvailable
$settings.IdleSettings.StopOnIdleEnd = $false
$settings.IdleSettings.RestartOnIdle = $false

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null

# Register Start Menu shortcut (indexed by Windows Search), App Paths, and Installed Apps entry.
$StartMenuDir = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonPrograms)) 'Flock Notes'
Assert-NotReparsePoint $StartMenuDir
New-Item -ItemType Directory -Path $StartMenuDir -Force | Out-Null
$StartLnk = Join-Path $StartMenuDir 'Flock Notes.lnk'
$wsh = New-Object -ComObject WScript.Shell
$sc = $wsh.CreateShortcut($StartLnk)
$sc.TargetPath = $InstallExe
$sc.WorkingDirectory = $InstallDir
$sc.Description = 'Flock Notes'
$sc.IconLocation = "$InstallExe,0"
$sc.Save()

$AppPathsKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\flock.exe'
New-Item -Path $AppPathsKey -Force | Out-Null
Set-ItemProperty -Path $AppPathsKey -Name '(Default)' -Value $InstallExe
Set-ItemProperty -Path $AppPathsKey -Name 'Path' -Value $InstallDir

# Write a self-contained uninstall helper inside C:\Program Files\FLOCK so Installed Apps
# never breaks if the dev repo folder on Desktop/OneDrive is moved or deleted.
$UninstHelper = Join-Path $InstallDir 'Uninstall-FLOCK.ps1'
@'
# Self-contained Protected FLOCK Uninstaller
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$TaskName   = 'FLOCK Guard'
$InstallDir = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)) 'FLOCK'
$InstallExe = Join-Path $InstallDir 'flock.exe'
$DataDir    = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)) 'FLOCK'

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error 'Run Uninstall-FLOCK.ps1 as Administrator to remove Flock Notes.'
    exit 1
}
foreach ($rp in @(
    (Join-Path $DataDir 'shield-recovery.txt'),
    (Join-Path $DataDir 'shield-recovery.tmp'),
    (Join-Path $env:LOCALAPPDATA 'FLOCK\shield-recovery.txt'),
    (Join-Path $env:LOCALAPPDATA 'FLOCK\shield-recovery.tmp')
)) {
    if (Test-Path -LiteralPath $rp) {
        throw "Active Shield recovery file detected ($rp). Unlock Shield first before uninstalling."
    }
}
if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue | Out-Null
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
}
foreach ($k in @('FlockNotes','FLOCKGuard')) {
    Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name $k -ErrorAction SilentlyContinue
}
if (Test-Path -LiteralPath $InstallExe -PathType Leaf) {
    try { & $InstallExe --stop-tray 2>$null | Out-Null } catch {}
    Start-Sleep -Milliseconds 350
}
Get-CimInstance Win32_Process -Filter "Name='flock.exe'" -ErrorAction SilentlyContinue | ForEach-Object {
    if ($_.ExecutablePath -and $_.ExecutablePath.Equals($InstallExe, [StringComparison]::OrdinalIgnoreCase)) {
        Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
    }
}
Start-Sleep -Milliseconds 350
Remove-Item -LiteralPath (Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonPrograms)) 'Flock Notes') -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\flock.exe' -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\FlockNotes' -Recurse -Force -ErrorAction SilentlyContinue
if (Test-Path -LiteralPath $InstallDir) {
    $it = Get-Item -LiteralPath $InstallDir -Force
    if (($it.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
        Remove-Item -LiteralPath $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
Write-Host 'Flock Notes removed cleanly. User vault in %LOCALAPPDATA%\FLOCK was preserved.' -ForegroundColor Green
'@ | Set-Content -LiteralPath $UninstHelper -Encoding UTF8 -Force
& $IcaclsExe $UninstHelper /setowner '*S-1-5-32-544' /L /Q | Out-Null
& $IcaclsExe $UninstHelper /reset /L /Q | Out-Null

$ProdVer = ([System.Diagnostics.FileVersionInfo]::GetVersionInfo($InstallExe).ProductVersion)
if (-not $ProdVer) { $ProdVer = '5.0.13' }
$UninstallKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\FlockNotes'
New-Item -Path $UninstallKey -Force | Out-Null
Set-ItemProperty -Path $UninstallKey -Name 'DisplayName' -Value 'Flock Notes'
Set-ItemProperty -Path $UninstallKey -Name 'DisplayVersion' -Value $ProdVer
Set-ItemProperty -Path $UninstallKey -Name 'Publisher' -Value 'Flock Notes'
Set-ItemProperty -Path $UninstallKey -Name 'DisplayIcon' -Value "$InstallExe,0"
Set-ItemProperty -Path $UninstallKey -Name 'InstallLocation' -Value $InstallDir
Set-ItemProperty -Path $UninstallKey -Name 'UninstallString' -Value "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$UninstHelper`""
Set-ItemProperty -Path $UninstallKey -Name 'NoModify' -Value 1 -Type DWord
Set-ItemProperty -Path $UninstallKey -Name 'NoRepair' -Value 1 -Type DWord

Write-Host "[5/6] Removing obsolete HKCU Run keys to prevent duplicate non-elevated launch..."
Remove-ObsoleteRunKeys

if ($AddDefenderExclusion) {
    Write-Host "      Adding explicit Windows Defender exclusion for $InstallExe..." -ForegroundColor Yellow
    Add-MpPreference -ExclusionPath $InstallExe
} else {
    Write-Host "      Defender left unchanged (pass -AddDefenderExclusion explicitly if you ever want one)." -ForegroundColor Gray
}

Write-Host "[6/6] Launching FLOCK Guard via Task Scheduler..."
if (-not $NoLaunch) {
    Start-ScheduledTask -TaskName $TaskName
    Start-Sleep -Seconds 2
    $running = Get-CimInstance Win32_Process -Filter "Name='flock.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.ExecutablePath -and $_.ExecutablePath.Equals($InstallExe, [System.StringComparison]::OrdinalIgnoreCase) }
    if ($null -eq $running) {
        Write-Warning "Task started, but flock.exe was not yet visible under $InstallExe. Check Task Scheduler history for '$TaskName'."
    } else {
        Write-Host "      FLOCK Guard running elevated from $InstallExe (PID $($running.ProcessId))" -ForegroundColor Green
    }
} else {
    Write-Host "      Skipped immediate launch (-NoLaunch)." -ForegroundColor Gray
}

Write-Host ""
Write-Host "DONE. Important honest notes:" -ForegroundColor Cyan
Write-Host " - Next logins start elevated with zero UAC prompt via Task Scheduler '$TaskName'."
Write-Host " - Task Manager -> Startup apps only shows Run keys/Startup folder, not Scheduled Tasks (intentional for No-UAC)."
Write-Host " - While running elevated, Windows UIPI blocks drag-and-drop from non-elevated Explorer into FLOCK."
Write-Host " - flock.exe is unsigned; Authenticode signing is recommended for long-term AV reputation."
Write-Host " - To remove cleanly later: run this script with -Uninstall (as Admin)."
