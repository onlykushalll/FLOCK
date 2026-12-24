<#
================================================================================
 FLOCK - Folder Lock (Tier-1 NTFS ACL sentry)
 File:    bin/flock.ps1
 Agent:   single entry point for all FLOCK operations on this PC.

 Design notes (read before modifying):
 - Lock    = append an explicit DENY ACE for the Everyone SID (S-1-1-0) with
             (OI)(CI) inheritance on the target folder. NTFS evaluates deny
             ACEs first, so every process on this machine (Explorer, cmd,
             PowerShell, other users, OneDrive) gets ACCESS DENIED.
 - Unlock  = remove that deny ACE. The owner of an object is always granted
             READ_CONTROL + WRITE_DAC implicitly by the Windows security
             model, so the owner can remove the deny WITHOUT admin rights,
             even while everything else is denied.
 - Truth   = the DACL itself. The registry file is only a cache. State is
             always re-derived from the live DACL, never trusted blindly.
 - Crypto  = PBKDF2-HMAC-SHA256. The verifier is a 32-byte derived key,
             compared in constant time. The app derives the candidate in the
             browser (WebCrypto) and passes the derived value; interactive
             console use derives locally from a SecureString prompt.
 - Output  = with -Json, exactly ONE compact JSON object is written to stdout
             and nothing else. All diagnostics go to stderr.
 - Safety  = every vault path passes guardrails (no drive roots, no system
             dirs, no profile roots, OneDrive requires acknowledgment).

 Exit codes: 0 ok | 1 guard/usage | 2 credential | 3 runtime | 4 state mismatch
================================================================================
#>
#requires -Version 5.1

[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('init','set-password','lock','unlock','status','list','relock-all','repair','selftest','audit','uninstall','help')]
    [string]$Command = 'status',

    [string]$Path,
    [string]$VerifyHash,        # hex PBKDF2 verifier presented by the caller (app mode)
    [string]$PasswordHash,      # hex verifier to store (init, app mode)
    [string]$NewPasswordHash,   # hex verifier to store (set-password, app mode)
    [string]$Salt,              # hex salt (init / set-password)
    [int]$Iterations = 210000,  # PBKDF2 iterations (init / set-password)
    [string]$ConfigDir,         # override config directory (selftest uses this)
    [int]$AutoRelockMinutes = 15,
    [switch]$Permanent,         # unlock: mark desired state = unlocked
    [switch]$OneDriveAcknowledged,
    [switch]$Prompt,            # unlock/init/set-password: console SecureString prompt
    [switch]$Force,             # init: overwrite existing config
    [switch]$Yes,               # uninstall: assume yes
    [switch]$Keep,              # selftest: keep temp artifacts
    [switch]$Json               # machine-readable single-line output
)

# ============================================================================
#region Bootstrap
# ============================================================================
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:ScriptPath = $PSCommandPath
if (-not $script:ScriptPath) { $script:ScriptPath = (Get-Variable -Name MyInvocation -Scope Script).Value.MyCommand.Definition }
$script:ScriptPath = [System.IO.Path]::GetFullPath($script:ScriptPath)
$script:BinDir     = Split-Path -Parent $script:ScriptPath
$script:FlockRoot  = Split-Path -Parent $script:BinDir

if ([string]::IsNullOrWhiteSpace($ConfigDir)) {
    $script:ConfigDir = Join-Path $script:FlockRoot 'config'
} else {
    $script:ConfigDir = [System.IO.Path]::GetFullPath($ConfigDir)
}
$script:LogDir       = Join-Path $script:FlockRoot 'logs'
$script:AssetsDir    = Join-Path $script:FlockRoot 'assets'
$script:BackupDir    = Join-Path $script:ConfigDir 'dacl-backups'
$script:ConfigFile   = Join-Path $script:ConfigDir 'flock-config.json'
$script:RegistryFile = Join-Path $script:ConfigDir 'vaults.json'
$script:AuditFile    = Join-Path $script:LogDir 'audit.jsonl'
$script:ManifestFile = Join-Path $script:ConfigDir 'kit-manifest.json'

$script:DenySid = 'S-1-1-0'              # Everyone
$script:DenyAce = '*S-1-1-0:(OI)(CI)(F)'

$script:ExitCode   = 0
$script:NoExit     = $false   # selftest invokes helpers; they must not terminate
$script:SelfTestMode = $false
#endregion

# ============================================================================
#region Output helpers
# ============================================================================
function Out-Info {
    param([string]$Message)
    if (-not $Json) { [Console]::Error.WriteLine($Message) }
}

function Complete-Json {
    # Emits the final result object and terminates (unless in selftest mode).
    param([hashtable]$Result)
    $Result['ok'] = ($script:ExitCode -eq 0)
    $Result['exitCode'] = $script:ExitCode
    $line = ConvertTo-Json -InputObject $Result -Compress -Depth 8
    [Console]::Out.WriteLine($line)
    if (-not $script:NoExit) { exit $script:ExitCode }
}

function Fail {
    param([string]$Code, [string]$Message, [int]$Exit = 3, [hashtable]$Extra = @{})
    $script:ExitCode = $Exit
    $h = @{ ok = $false; error = @{ code = $Code; message = $Message } }
    foreach ($k in $Extra.Keys) { $h[$k] = $Extra[$k] }
    $h['exitCode'] = $Exit
    if ($Json) {
        [Console]::Out.WriteLine((ConvertTo-Json -InputObject $h -Compress -Depth 8))
    } else {
        [Console]::Error.WriteLine("FLOCK ERROR [$Code]: $Message")
    }
    if (-not $script:NoExit) { exit $Exit }
    # In selftest mode the caller inspects $script:ExitCode.
}
#endregion

# ============================================================================
#region Generic helpers
# ============================================================================
function Get-Val {
    # StrictMode-safe optional key lookup (missing key -> $null, no throw).
    param($Map, [string]$Key)
    if ($null -eq $Map) { return $null }
    if ($Map -is [hashtable]) {
        if ($Map.ContainsKey($Key)) { return $Map[$Key] }
        return $null
    }
    if ($Map -is [System.Management.Automation.PSCustomObject]) {
        $p = $Map.PSObject.Properties[$Key]
        if ($p) { return $p.Value }
        return $null
    }
    return $null
}

function ConvertTo-HashtableDeep {
    # PS 5.1 ConvertFrom-Json returns PSCustomObject; walk it into hashtables.
    param($Node)
    if ($null -eq $Node) { return $null }
    if ($Node -is [System.Management.Automation.PSCustomObject]) {
        $h = @{}
        foreach ($p in $Node.PSObject.Properties) { $h[$p.Name] = ConvertTo-HashtableDeep -Node $p.Value }
        return $h
    }
    if ($Node -is [System.Collections.IList]) {
        $arr = @()
        foreach ($item in $Node) { $arr += ,(ConvertTo-HashtableDeep -Node $item) }
        return ,$arr
    }
    return $Node
}

function ConvertFrom-Hex {
    param([string]$Hex)
    $clean = ($Hex -replace '[^0-9A-Fa-f]', '')
    if ($clean.Length % 2 -ne 0) { throw "invalid hex string (odd length)" }
    $bytes = New-Object -TypeName byte[] -ArgumentList ($clean.Length / 2)
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        $bytes[$i] = [Convert]::ToByte($clean.Substring($i * 2, 2), 16)
    }
    return ,$bytes
}

function Get-Pbkdf2Hex {
    param([string]$Password, [byte[]]$SaltBytes, [int]$Iter)
    $pb = New-Object -TypeName System.Security.Cryptography.Rfc2898DeriveBytes -ArgumentList @(
        $Password, $SaltBytes, $Iter, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    try {
        $bytes = $pb.GetBytes(32)
        return ([BitConverter]::ToString($bytes) -replace '-', '')
    } finally { $pb.Dispose() }
}

function Compare-HexFixedTime {
    param([string]$A, [string]$B)
    if ([string]::IsNullOrEmpty($A) -or [string]::IsNullOrEmpty($B)) { return $false }
    if ($A.Length -ne $B.Length) { return $false }
    $ba = ConvertFrom-Hex -Hex $A
    $bb = ConvertFrom-Hex -Hex $B
    $diff = 0
    for ($i = 0; $i -lt $ba.Length; $i++) { $diff = $diff -bor ($ba[$i] -bxor $bb[$i]) }
    return ($diff -eq 0)
}

function Get-PathSlug {
    param([string]$VaultPath)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $norm = $VaultPath.TrimEnd('\').ToUpperInvariant()
        $hash = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($norm))
        return (([BitConverter]::ToString($hash) -replace '-', '').Substring(0, 16).ToLowerInvariant())
    } finally { $sha.Dispose() }
}

function Invoke-Native {
    # Runs a native executable with stderr redirected, immune to
    # $ErrorActionPreference='Stop' (PS 5.1 turns redirected ErrorRecords
    # into terminating errors otherwise). Returns the process exit code.
    param([string]$Exe, [string[]]$Argv)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        if ($null -ne $Argv -and $Argv.Count -ge 1) {
            $null = & $Exe @Argv 2>&1
        } else {
            $null = & $Exe 2>&1
        }
        return $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
}

function Invoke-Icacls {
    param([string[]]$Argv)
    return (Invoke-Native -Exe 'icacls.exe' -Argv $Argv)
}

function Write-Audit {
    param([string]$Event, [string]$Level = 'info', [hashtable]$Data = @{})
    try {
        # Ensure the AUDIT FILE's own parent exists (LogDir and AuditFile can
        # point at different trees in selftest sandbox mode).
        $auditDir = Split-Path -Parent $script:AuditFile
        if (-not [System.IO.Directory]::Exists($auditDir)) {
            [System.IO.Directory]::CreateDirectory($auditDir) | Out-Null
        }
        $entry = [ordered]@{
            ts    = (Get-Date).ToUniversalTime().ToString('o')
            event = $Event
            level = $Level
            user  = [Environment]::UserName
            host  = [Environment]::MachineName
            pid   = $PID
            data  = $Data
        }
        $line = ConvertTo-Json -InputObject $entry -Compress -Depth 5
        $enc = New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
        [System.IO.File]::AppendAllText($script:AuditFile, $line + [char]10, $enc)
    } catch {
        [Console]::Error.WriteLine('FLOCK-AUDIT-WARN: ' + $_.Exception.Message)
    }
}

function Read-AuditTail {
    param([int]$Count = 40)
    if (-not [System.IO.File]::Exists($script:AuditFile)) { return @() }
    $lines = [System.IO.File]::ReadAllLines($script:AuditFile)
    $out = @()
    $start = [Math]::Max(0, $lines.Length - $Count)
    for ($i = $start; $i -lt $lines.Length; $i++) {
        if ([string]::IsNullOrWhiteSpace($lines[$i])) { continue }
        $out += ,(ConvertTo-HashtableDeep -Node (ConvertFrom-Json $lines[$i]))
    }
    return ,$out
}

function Read-Config {
    if (-not [System.IO.File]::Exists($script:ConfigFile)) { return $null }
    try {
        return (ConvertTo-HashtableDeep -Node (ConvertFrom-Json ([System.IO.File]::ReadAllText($script:ConfigFile))))
    } catch {
        return $null
    }
}

function Write-Config {
    param([hashtable]$Config)
    if (-not (Test-Path -LiteralPath $script:ConfigDir)) {
        [System.IO.Directory]::CreateDirectory($script:ConfigDir) | Out-Null
    }
    $json = ConvertTo-Json -InputObject $Config -Depth 6
    $enc = New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
    [System.IO.File]::WriteAllText($script:ConfigFile, $json, $enc)
}

function Read-Registry {
    if (-not [System.IO.File]::Exists($script:RegistryFile)) { return @{ version = 1; vaults = @() } }
    try {
        $reg = ConvertTo-HashtableDeep -Node (ConvertFrom-Json ([System.IO.File]::ReadAllText($script:RegistryFile)))
        $vaults = Get-Val -Map $reg -Key 'vaults'
        if ($null -eq $vaults) { $reg['vaults'] = @() }
        return $reg
    } catch {
        return @{ version = 1; vaults = @(); corrupt = $true }
    }
}

function Write-Registry {
    param([hashtable]$Registry)
    if (-not (Test-Path -LiteralPath $script:ConfigDir)) {
        [System.IO.Directory]::CreateDirectory($script:ConfigDir) | Out-Null
    }
    $json = ConvertTo-Json -InputObject $Registry -Depth 6
    $enc = New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
    [System.IO.File]::WriteAllText($script:RegistryFile, $json, $enc)
}

function Get-RegistryEntry {
    param([hashtable]$Registry, [string]$VaultPath)
    $norm = $VaultPath.TrimEnd('\').ToUpperInvariant()
    $vaults = Get-Val -Map $Registry -Key 'vaults'
    if ($null -eq $vaults) { return $null }
    foreach ($v in $vaults) {
        $p = [string](Get-Val -Map $v -Key 'path')
        if (-not [string]::IsNullOrEmpty($p) -and $p.TrimEnd('\').ToUpperInvariant() -eq $norm) { return $v }
    }
    return $null
}

function Get-FileSha256Hex {
    param([string]$FilePath)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $fs = [System.IO.File]::OpenRead($FilePath)
        try {
            $hash = $sha.ComputeHash($fs)
            return (([BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant())
        } finally { $fs.Dispose() }
    } finally { $sha.Dispose() }
}
#endregion

# ============================================================================
#region Guardrails
# ============================================================================
function Get-OneDriveRoots {
    $roots = @()
    foreach ($name in @('OneDrive','OneDriveConsumer','OneDriveCommercial')) {
        $val = [Environment]::GetEnvironmentVariable($name)
        if (-not [string]::IsNullOrEmpty($val)) { $roots += $val }
    }
    return $roots
}

function Test-IsOneDrivePath {
    param([string]$TestPath)
    foreach ($root in (Get-OneDriveRoots)) {
        $r = $root.TrimEnd('\')
        $p = $TestPath.TrimEnd('\')
        if ($p.StartsWith($r + '\', [StringComparison]::OrdinalIgnoreCase) -or $p -ieq $r) { return $true }
    }
    if ($TestPath -imatch '\\OneDrive( -[^\\]+)?\\') { return $true }
    return $false
}

function Assert-SafeVaultPath {
    # THROWS on violation. Returns the normalized full path on success.
    param([string]$VaultPath, [switch]$AllowOneDrive)
    if ([string]::IsNullOrWhiteSpace($VaultPath)) {
        throw 'FLOCK-GUARD: vault path is empty'
    }
    $full = [System.IO.Path]::GetFullPath($VaultPath)
    if (-not [System.IO.Directory]::Exists($full)) {
        throw ('FLOCK-GUARD: not an existing directory: ' + $full)
    }
    $root = [System.IO.Path]::GetPathRoot($full)
    if ($full.TrimEnd('\') -ieq $root.TrimEnd('\')) {
        throw ('FLOCK-GUARD: drive roots cannot be vaults: ' + $full)
    }

    $forbidden = @(
        $env:SystemRoot,
        ($env:SystemDrive + '\Program Files'),
        ($env:SystemDrive + '\Program Files (x86)'),
        ($env:SystemDrive + '\ProgramData'),
        ($env:SystemDrive + '\Users'),
        [Environment]::GetFolderPath('UserProfile'),
        [Environment]::GetFolderPath('Desktop'),
        [Environment]::GetFolderPath('MyDocuments'),
        [Environment]::GetFolderPath('MyPictures'),
        [Environment]::GetFolderPath('MyMusic'),
        [Environment]::GetFolderPath('MyVideos'),
        [Environment]::GetFolderPath('ApplicationData'),
        $script:FlockRoot
    )
    $candidate = $full.TrimEnd('\') + '\'
    foreach ($f in $forbidden) {
        if ([string]::IsNullOrEmpty($f)) { continue }
        $fx = [System.IO.Path]::GetFullPath($f).TrimEnd('\')
        if ($full.TrimEnd('\') -ieq $fx) {
            throw ('FLOCK-GUARD: refusing to lock a protected location: ' + $full)
        }
        if ($fx.StartsWith($candidate, [StringComparison]::OrdinalIgnoreCase)) {
            throw ('FLOCK-GUARD: vault is a parent of a protected location (' + $fx + ')')
        }
    }
    if (-not $AllowOneDrive) {
        if (Test-IsOneDrivePath -TestPath $full) {
            throw ('FLOCK-GUARD-ONEDRIVE: path is inside a OneDrive-synced tree. OneDrive cannot read locked folders and will report sync errors. Review SECURITY-NOTES.txt, then pass -OneDriveAcknowledged.')
        }
    }
    return $full
}
#endregion

# ============================================================================
#region State (the DACL is the truth)
# ============================================================================
function Get-FlockState {
    param([string]$VaultPath)
    if (-not [System.IO.Directory]::Exists($VaultPath)) { return 'missing' }
    try {
        $acl = Get-Acl -LiteralPath $VaultPath
        foreach ($ace in $acl.Access) {
            if ($null -eq $ace) { continue }
            if ($ace.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Deny) { continue }
            # OneDrive stamps an INHERITED Everyone-deny (Delete-subdirs-only)
            # on synced folders as delete protection. FLOCK's own lock is an
            # EXPLICIT full-control deny added to the vault itself — so only
            # non-inherited deny ACEs count as "locked by FLOCK".
            if ($ace.IsInherited) { continue }
            $sidValue = $null
            if ($ace.IdentityReference -is [System.Security.Principal.SecurityIdentifier]) {
                $sidValue = $ace.IdentityReference.Value
            } else {
                try { $sidValue = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value }
                catch { $sidValue = $ace.IdentityReference.ToString() }
            }
            if ($sidValue -eq $script:DenySid) { return 'locked' }
        }
        return 'unlocked'
    } catch {
        return 'unknown'
    }
}

function Test-ChildAccess {
    # Returns $true when the current process is BLOCKED from listing the folder.
    param([string]$VaultPath)
    try {
        $null = [System.IO.Directory]::GetFileSystemEntries($VaultPath)
        return $false
    } catch [System.UnauthorizedAccessException] {
        return $true
    } catch {
        return $false
    }
}
#endregion

# ============================================================================
#region Padlock icon (desktop.ini)
# ============================================================================
function Install-PadlockIcon {
    param([string]$VaultPath, [string]$Slug)
    $ini = Join-Path $VaultPath 'desktop.ini'
    if ([System.IO.File]::Exists($ini)) {
        $bak = Join-Path $script:BackupDir ($Slug + '.desktop.ini.bak')
        if (-not [System.IO.File]::Exists($bak)) {
            [System.IO.File]::Copy($ini, $bak, $true)
        }
    }
    $ico = Join-Path $script:AssetsDir 'lock.ico'
    $content = "[.ShellClassInfo]`r`nIconResource=" + $ico + ",0`r`n"
    [System.IO.File]::WriteAllText($ini, $content, [System.Text.Encoding]::Unicode)
    [System.IO.File]::SetAttributes($ini, ([System.IO.FileAttributes]::Hidden -bor [System.IO.FileAttributes]::System))
    $cur = [System.IO.File]::GetAttributes($VaultPath)
    if (($cur -band [System.IO.FileAttributes]::ReadOnly) -eq 0) {
        [System.IO.File]::SetAttributes($VaultPath, ($cur -bor [System.IO.FileAttributes]::ReadOnly))
    }
}

function Remove-PadlockIcon {
    param([string]$VaultPath, [string]$Slug)
    $cur = [System.IO.File]::GetAttributes($VaultPath)
    if (($cur -band [System.IO.FileAttributes]::ReadOnly) -ne 0) {
        [System.IO.File]::SetAttributes($VaultPath, ($cur -band (-bnot [System.IO.FileAttributes]::ReadOnly)))
    }
    $ini = Join-Path $VaultPath 'desktop.ini'
    if (-not [System.IO.File]::Exists($ini)) { return }
    $bak = Join-Path $script:BackupDir ($Slug + '.desktop.ini.bak')
    try {
        if ([System.IO.File]::Exists($bak)) {
            [System.IO.File]::Copy($bak, $ini, $true)
            [System.IO.File]::SetAttributes($ini, ([System.IO.FileAttributes]::Hidden -bor [System.IO.FileAttributes]::System))
        } else {
            [System.IO.File]::SetAttributes($ini, [System.IO.FileAttributes]::Normal)
            [System.IO.File]::Delete($ini)
        }
    } catch {
        # Cosmetic only; never fail an unlock because of icon cleanup.
        [Console]::Error.WriteLine('FLOCK-ICON-WARN: ' + $_.Exception.Message)
    }
}
#endregion

# ============================================================================
#region Scheduled tasks (auto-relock)
# ============================================================================
function Get-FlockTaskAction {
    $arg = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $script:ScriptPath + '" relock-all -Json'
    return (New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg)
}

function Register-BootRelockTask {
    if ($script:SelfTestMode) { return $false }
    try {
        $action = Get-FlockTaskAction
        $trigger = New-ScheduledTaskTrigger -AtLogOn
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
        Register-ScheduledTask -TaskName 'FLOCK-BootRelock' -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
        return $true
    } catch {
        [Console]::Error.WriteLine('FLOCK-TASK-WARN: could not register boot relock task: ' + $_.Exception.Message)
        return $false
    }
}

function Register-AutoRelockTimer {
    param([int]$Minutes)
    if ($script:SelfTestMode) { return $false }
    if ($Minutes -le 0) { return $false }
    try {
        $null = Remove-AutoRelockTimer
        $deadline = (Get-Date).AddMinutes($Minutes)
        $trigger = New-ScheduledTaskTrigger -Once -At $deadline
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
        Register-ScheduledTask -TaskName 'FLOCK-AutoRelock' -Action (Get-FlockTaskAction) -Trigger $trigger -Settings $settings -Force | Out-Null
        return $true
    } catch {
        [Console]::Error.WriteLine('FLOCK-TASK-WARN: could not register auto-relock timer: ' + $_.Exception.Message)
        return $false
    }
}

function Remove-AutoRelockTimer {
    try {
        $t = Get-ScheduledTask -TaskName 'FLOCK-AutoRelock' -ErrorAction SilentlyContinue
        if ($t) { Unregister-ScheduledTask -TaskName 'FLOCK-AutoRelock' -Confirm:$false }
        return $true
    } catch { return $false }
}

function Remove-BootRelockTask {
    try {
        $t = Get-ScheduledTask -TaskName 'FLOCK-BootRelock' -ErrorAction SilentlyContinue
        if ($t) { Unregister-ScheduledTask -TaskName 'FLOCK-BootRelock' -Confirm:$false }
        return $true
    } catch { return $false }
}

function Get-TaskStates {
    $out = @{ autoRelock = $false; bootRelock = $false }
    try {
        $t = Get-ScheduledTask -TaskName 'FLOCK-AutoRelock' -ErrorAction SilentlyContinue
        if ($t) { $out['autoRelock'] = $true }
    } catch { }
    try {
        $t = Get-ScheduledTask -TaskName 'FLOCK-BootRelock' -ErrorAction SilentlyContinue
        if ($t) { $out['bootRelock'] = $true }
    } catch { }
    return $out
}
#endregion

# ============================================================================
#region Credential verification
# ============================================================================
function Get-SecretFromPrompt {
    param([string]$Label = 'FLOCK password')
    $sec = Read-Host -AsSecureString $Label
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try {
        return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    } finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}

function Test-Credential {
    # Verifies caller-supplied credential material against the stored config.
    # Returns $true/$false. Never throws.
    param([hashtable]$Config, [string]$VerifyHash, [switch]$Prompt)
    try {
        if ($null -eq $Config) { return $false }
        $pb = Get-Val -Map $Config -Key 'pbkdf2'
        if ($null -eq $pb) { return $false }
        $stored  = [string](Get-Val -Map $pb -Key 'verifierHex')
        $saltHex = [string](Get-Val -Map $pb -Key 'saltHex')
        $iter    = [int](Get-Val -Map $pb -Key 'iterations')
        if ([string]::IsNullOrEmpty($stored) -or [string]::IsNullOrEmpty($saltHex) -or $iter -le 0) { return $false }
        $candidate = $null
        if (-not [string]::IsNullOrEmpty($VerifyHash)) {
            $candidate = $VerifyHash
        } elseif ($Prompt) {
            $secret = Get-SecretFromPrompt
            $candidate = Get-Pbkdf2Hex -Password $secret -SaltBytes (ConvertFrom-Hex -Hex $saltHex) -Iter $iter
        } else {
            return $false
        }
        return (Compare-HexFixedTime -A $candidate -B $stored)
    } catch {
        return $false
    }
}
#endregion

# ============================================================================
#region Core lock / unlock
# ============================================================================
function Invoke-FlockLock {
    param([string]$VaultPath, [switch]$AllowOneDrive)

    $full = $null
    try {
        $full = Assert-SafeVaultPath -VaultPath $VaultPath -AllowOneDrive:$AllowOneDrive
    } catch {
        $msg = $_.Exception.Message
        $code = 'GUARD'
        if ($msg -like 'FLOCK-GUARD-ONEDRIVE*') { $code = 'GUARD_ONEDRIVE' }
        Fail -Code $code -Message $msg -Exit 1
    }
    $slug = Get-PathSlug -VaultPath $full

    $state = Get-FlockState -VaultPath $full
    if ($state -eq 'locked') {
        Write-Audit -Event 'lock' -Level 'info' -Data @{ path = $full; result = 'already-locked' }
        Complete-Json -Result @{ command = 'lock'; path = $full; state = 'locked'; note = 'already locked' }
    }

    if (-not (Test-Path -LiteralPath $script:BackupDir)) {
        [System.IO.Directory]::CreateDirectory($script:BackupDir) | Out-Null
    }

    # 1) Backup the current DACL (folder itself only - cheap even for big trees)
    $aclBackup = Join-Path $script:BackupDir ($slug + '.acl')
    $code = Invoke-Icacls -Argv @($full, '/save', $aclBackup)
    if ($code -ne 0) {
        Fail -Code 'ACLBACKUP' -Message ('icacls /save failed (exit ' + $code + ') for ' + $full) -Exit 3
    }

    # 2) Padlock icon FIRST (needs write access to the folder interior)
    try {
        Install-PadlockIcon -VaultPath $full -Slug $slug
    } catch {
        Out-Info ('FLOCK-ICON-WARN: ' + $_.Exception.Message)
    }

    # 3) Apply the deny ACE (the actual lock)
    $code = Invoke-Icacls -Argv @($full, '/deny', $script:DenyAce)
    if ($code -ne 0) {
        Fail -Code 'LOCK' -Message ('icacls /deny failed (exit ' + $code + ') for ' + $full) -Exit 3
    }

    # 4) Verify the lock took effect
    $newState = Get-FlockState -VaultPath $full
    $blocked  = Test-ChildAccess -VaultPath $full
    if ($newState -ne 'locked' -or -not $blocked) {
        Fail -Code 'LOCKVERIFY' -Message ('lock verification failed: state=' + $newState + ' blocked=' + $blocked) -Exit 4
    }

    # 5) Update registry (desired = locked)
    $reg = Read-Registry
    $entry = Get-RegistryEntry -Registry $reg -VaultPath $full
    if ($null -eq $entry) {
        $entry = @{ path = $full; addedAt = (Get-Date).ToUniversalTime().ToString('o') }
        $vaults = Get-Val -Map $reg -Key 'vaults'
        if ($null -eq $vaults) { $vaults = @() }
        $vaults += $entry
        $reg['vaults'] = $vaults
    }
    $entry['desired'] = 'locked'
    $entry['lastLockedAt'] = (Get-Date).ToUniversalTime().ToString('o')
    Write-Registry -Registry $reg

    Write-Audit -Event 'lock' -Level 'success' -Data @{ path = $full; result = 'locked'; slug = $slug }

    if ($Json) {
        Complete-Json -Result @{ command = 'lock'; path = $full; state = 'locked'; blocked = $true; slug = $slug }
    } else {
        Out-Info ('FLOCK: locked ' + $full)
        exit 0
    }
}

function Invoke-FlockUnlock {
    param([string]$VaultPath, [string]$VerifyHash, [switch]$Permanent, [switch]$Prompt)

    if ([string]::IsNullOrWhiteSpace($VaultPath)) {
        Fail -Code 'USAGE' -Message 'unlock requires -Path' -Exit 1
    }
    $full = [System.IO.Path]::GetFullPath($VaultPath)
    if (-not [System.IO.Directory]::Exists($full)) {
        Fail -Code 'MISSING' -Message ('vault folder not found: ' + $full) -Exit 1
    }

    $config = Read-Config
    if ($null -eq $config) {
        Fail -Code 'NOCONFIG' -Message ('no FLOCK config found at ' + $script:ConfigFile + ' - run init first') -Exit 1
    }

    $state = Get-FlockState -VaultPath $full
    if ($state -eq 'unlocked') {
        if ($Permanent) {
            $reg = Read-Registry
            $entry = Get-RegistryEntry -Registry $reg -VaultPath $full
            if ($null -ne $entry) {
                $entry['desired'] = 'unlocked'
                $entry['lastUnlockedAt'] = (Get-Date).ToUniversalTime().ToString('o')
                Write-Registry -Registry $reg
            }
            $null = Remove-AutoRelockTimer
        }
        Write-Audit -Event 'unlock' -Level 'info' -Data @{ path = $full; result = 'already-unlocked' }
        Complete-Json -Result @{ command = 'unlock'; path = $full; state = 'unlocked'; note = 'already unlocked' }
    }
    if ($state -eq 'missing') {
        Fail -Code 'MISSING' -Message 'vault folder not found' -Exit 1
    }

    # Credential gate
    $ok = Test-Credential -Config $config -VerifyHash $VerifyHash -Prompt:$Prompt
    $hashPrefix = ''
    if (-not [string]::IsNullOrEmpty($VerifyHash)) {
        $hashPrefix = $VerifyHash.Substring(0, [Math]::Min(8, $VerifyHash.Length))
    }
    if (-not $ok) {
        Write-Audit -Event 'unlock-denied' -Level 'warn' -Data @{ path = $full; hashPrefix = $hashPrefix }
        Fail -Code 'CREDENTIAL' -Message 'unlock refused: credential verification failed' -Exit 2
    }

    # Remove the deny ACE (owner-implicit WRITE_DAC makes this work without elevation)
    $code = Invoke-Icacls -Argv @($full, '/remove:d', ('*' + $script:DenySid))
    if ($code -ne 0) {
        Fail -Code 'UNLOCK' -Message ('icacls /remove:d failed (exit ' + $code + ') for ' + $full) -Exit 3
    }

    $newState = Get-FlockState -VaultPath $full
    if ($newState -ne 'unlocked') {
        Fail -Code 'UNLOCKVERIFY' -Message ('unlock verification failed: state=' + $newState) -Exit 4
    }

    # Icon cleanup (needs write access again)
    $slug = Get-PathSlug -VaultPath $full
    Remove-PadlockIcon -VaultPath $full -Slug $slug

    # Registry + timer
    $reg = Read-Registry
    $entry = Get-RegistryEntry -Registry $reg -VaultPath $full
    if ($null -eq $entry) {
        $entry = @{ path = $full; addedAt = (Get-Date).ToUniversalTime().ToString('o') }
        $vaults = Get-Val -Map $reg -Key 'vaults'
        if ($null -eq $vaults) { $vaults = @() }
        $vaults += $entry
        $reg['vaults'] = $vaults
    }
    $entry['lastUnlockedAt'] = (Get-Date).ToUniversalTime().ToString('o')

    $minutes = [int](Get-Val -Map $config -Key 'autoRelockMinutes')
    if ($minutes -lt 0) { $minutes = 15 }

    $timerRegistered = $false
    if ($Permanent) {
        $entry['desired'] = 'unlocked'
        $null = Remove-AutoRelockTimer
    } else {
        $entry['desired'] = 'locked'   # temporary opening: still wants to be locked
        $timerRegistered = Register-AutoRelockTimer -Minutes $minutes
    }
    Write-Registry -Registry $reg

    Write-Audit -Event 'unlock' -Level 'success' -Data @{
        path = $full; result = 'unlocked'; permanent = [bool]$Permanent; autoRelockMinutes = $minutes
    }

    if ($Json) {
        Complete-Json -Result @{
            command = 'unlock'; path = $full; state = 'unlocked'
            permanent = [bool]$Permanent; autoRelockMinutes = $minutes; timerRegistered = $timerRegistered
        }
    } else {
        Out-Info ('FLOCK: unlocked ' + $full)
        if (-not $Permanent -and $minutes -gt 0) { Out-Info ('FLOCK: auto-relock scheduled in ' + $minutes + ' minute(s)') }
        exit 0
    }
}

function Invoke-FlockRelockAll {
    # Re-applies the deny ACE to every vault whose desired state is 'locked'
    # but whose live DACL says otherwise. Never locks a vault that the user
    # has marked permanently unlocked. Used by the auto-relock timer and the
    # boot task.
    $config = Read-Config
    if ($null -eq $config) { Fail -Code 'NOCONFIG' -Message 'no config - run init first' -Exit 1 }
    $reg = Read-Registry
    $relocked = @()
    $checked = 0
    $vaults = Get-Val -Map $reg -Key 'vaults'
    if ($null -ne $vaults) {
        foreach ($v in $vaults) {
            $p = [string](Get-Val -Map $v -Key 'path')
            if ([string]::IsNullOrEmpty($p)) { continue }
            $desired = [string](Get-Val -Map $v -Key 'desired')
            if ($desired -ne 'locked') { continue }
            $checked++
            $state = Get-FlockState -VaultPath $p
            if ($state -eq 'unlocked') {
                $code = Invoke-Icacls -Argv @($p, '/deny', $script:DenyAce)
                if ($code -eq 0 -and (Get-FlockState -VaultPath $p) -eq 'locked') {
                    $relocked += $p
                    Write-Audit -Event 'relock' -Level 'success' -Data @{ path = $p; via = 'relock-all' }
                } else {
                    Write-Audit -Event 'relock-failed' -Level 'error' -Data @{ path = $p }
                }
            }
        }
    }
    $null = Remove-AutoRelockTimer
    if ($Json) {
        Complete-Json -Result @{ command = 'relock-all'; checked = $checked; relocked = $relocked }
    } else {
        Out-Info ('FLOCK: relock-all checked ' + $checked + ', relocked ' + $relocked.Count)
        exit 0
    }
}
#endregion

# ============================================================================
#region Commands: init / set-password / status / repair / audit / uninstall
# ============================================================================
function Invoke-FlockInit {
    param([string]$PasswordHash, [string]$Salt, [int]$Iterations, [int]$AutoRelockMinutes, [switch]$Prompt, [switch]$Force)

    if (-not (Test-Path -LiteralPath $script:ConfigDir)) {
        [System.IO.Directory]::CreateDirectory($script:ConfigDir) | Out-Null
    }
    if (-not (Test-Path -LiteralPath $script:LogDir)) {
        [System.IO.Directory]::CreateDirectory($script:LogDir) | Out-Null
    }
    if (-not (Test-Path -LiteralPath $script:BackupDir)) {
        [System.IO.Directory]::CreateDirectory($script:BackupDir) | Out-Null
    }

    $existing = Read-Config
    if ($null -ne $existing -and -not $Force) {
        Fail -Code 'EXISTS' -Message 'config already exists (pass -Force to overwrite). Use set-password to change the password.' -Exit 1
    }

    # Derive or accept the verifier
    $verifier = ''
    $saltHex = ''
    $iters = $Iterations
    if ($Prompt) {
        if ($iters -lt 100000) { $iters = 210000 }
        $secret = Get-SecretFromPrompt -Label 'Choose a FLOCK password'
        $saltBytes = New-Object -TypeName byte[] -ArgumentList 16
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($saltBytes) } finally { $rng.Dispose() }
        $saltHex = ([BitConverter]::ToString($saltBytes) -replace '-', '')
        $verifier = Get-Pbkdf2Hex -Password $secret -SaltBytes $saltBytes -Iter $iters
    } else {
        if ([string]::IsNullOrEmpty($PasswordHash) -or [string]::IsNullOrEmpty($Salt) -or $Iterations -lt 1) {
            Fail -Code 'USAGE' -Message 'init requires -PasswordHash, -Salt and -Iterations (app mode), or -Prompt (interactive mode)' -Exit 1
        }
        if ($PasswordHash -notmatch '^[0-9A-Fa-f]{64}$') { Fail -Code 'USAGE' -Message 'PasswordHash must be 64 hex chars (32 bytes)' -Exit 1 }
        if ($Salt -notmatch '^[0-9A-Fa-f]{32,128}$') { Fail -Code 'USAGE' -Message 'Salt must be 16-64 bytes of hex' -Exit 1 }
        $verifier = $PasswordHash.ToUpperInvariant()
        $saltHex = $Salt.ToUpperInvariant()
    }

    $config = @{
        version            = 1
        pbkdf2             = @{
            algorithm   = 'PBKDF2-HMAC-SHA256'
            iterations  = $iters
            saltHex     = $saltHex
            verifierHex = $verifier
        }
        autoRelockMinutes  = $AutoRelockMinutes
        flockRoot          = $script:FlockRoot
        createdAt          = (Get-Date).ToUniversalTime().ToString('o')
        host               = [Environment]::MachineName
    }
    Write-Config -Config $config

    # Write kit integrity manifest (bin + assets + docs)
    $manifest = @{ version = 1; generatedAt = (Get-Date).ToUniversalTime().ToString('o'); files = @{} }
    foreach ($rel in @('bin\flock.ps1','assets\lock.ico','assets\lock-256.png','README.txt','SECURITY-NOTES.txt','uninstall.ps1')) {
        $abs = Join-Path $script:FlockRoot $rel
        if ([System.IO.File]::Exists($abs)) {
            $manifest['files'][$rel] = Get-FileSha256Hex -FilePath $abs
        }
    }
    $manifestJson = ConvertTo-Json -InputObject $manifest -Depth 4
    $enc = New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
    [System.IO.File]::WriteAllText($script:ManifestFile, $manifestJson, $enc)

    # Boot relock task (re-locks desired=locked vaults at logon)
    $bootOk = Register-BootRelockTask

    Write-Audit -Event 'init' -Level 'success' -Data @{ iterations = $iters; bootTask = $bootOk }

    Complete-Json -Result @{
        command = 'init'
        config  = @{ algorithm = 'PBKDF2-HMAC-SHA256'; iterations = $iters; saltHex = $saltHex }
        autoRelockMinutes = $AutoRelockMinutes
        bootTask = $bootOk
    }
}

function Invoke-FlockSetPassword {
    param([string]$VerifyHash, [string]$NewPasswordHash, [string]$NewSalt, [int]$NewIterations, [switch]$Prompt)

    $config = Read-Config
    if ($null -eq $config) { Fail -Code 'NOCONFIG' -Message 'no config - run init first' -Exit 1 }
    if (-not (Test-Credential -Config $config -VerifyHash $VerifyHash -Prompt:$Prompt)) {
        Write-Audit -Event 'set-password-denied' -Level 'warn' -Data @{ }
        Fail -Code 'CREDENTIAL' -Message 'current password verification failed' -Exit 2
    }
    if ($Prompt) {
        $secret = Get-SecretFromPrompt -Label 'New FLOCK password'
        $saltBytes = New-Object -TypeName byte[] -ArgumentList 16
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($saltBytes) } finally { $rng.Dispose() }
        $saltHex = ([BitConverter]::ToString($saltBytes) -replace '-', '')
        $iters = [int](Get-Val -Map (Get-Val -Map $config -Key 'pbkdf2') -Key 'iterations')
        $verifier = Get-Pbkdf2Hex -Password $secret -SaltBytes $saltBytes -Iter $iters
    } else {
        if ([string]::IsNullOrEmpty($NewPasswordHash) -or [string]::IsNullOrEmpty($NewSalt) -or $NewIterations -lt 1) {
            Fail -Code 'USAGE' -Message 'set-password requires -NewPasswordHash, -NewSalt and -NewIterations (or -Prompt)' -Exit 1
        }
        if ($NewPasswordHash -notmatch '^[0-9A-Fa-f]{64}$') { Fail -Code 'USAGE' -Message 'NewPasswordHash must be 64 hex chars' -Exit 1 }
        if ($NewSalt -notmatch '^[0-9A-Fa-f]{32,128}$') { Fail -Code 'USAGE' -Message 'NewSalt must be 16-64 bytes of hex' -Exit 1 }
        $saltHex = $NewSalt.ToUpperInvariant()
        $iters = $NewIterations
        $verifier = $NewPasswordHash.ToUpperInvariant()
    }
    $pb = Get-Val -Map $config -Key 'pbkdf2'
    $pb['saltHex'] = $saltHex
    $pb['iterations'] = $iters
    $pb['verifierHex'] = $verifier
    Write-Config -Config $config
    Write-Audit -Event 'set-password' -Level 'success' -Data @{ iterations = $iters }
    Complete-Json -Result @{ command = 'set-password'; iterations = $iters }
}

function Get-KitIntegrity {
    $out = @{ checked = 0; mismatches = @() }
    if (-not [System.IO.File]::Exists($script:ManifestFile)) { return $out }
    try {
        $manifest = ConvertTo-HashtableDeep -Node (ConvertFrom-Json ([System.IO.File]::ReadAllText($script:ManifestFile)))
        $files = Get-Val -Map $manifest -Key 'files'
        if ($null -ne $files) {
            foreach ($rel in $files.Keys) {
                $abs = Join-Path $script:FlockRoot $rel
                $out['checked'] = $out['checked'] + 1
                if (-not [System.IO.File]::Exists($abs)) {
                    $out['mismatches'] += ($rel + ' (missing)')
                } else {
                    $actual = Get-FileSha256Hex -FilePath $abs
                    if ($actual -ne [string]$files[$rel]) {
                        $out['mismatches'] += ($rel + ' (modified)')
                    }
                }
            }
        }
    } catch { }
    return $out
}

function Invoke-FlockStatus {
    param([string]$StatusPath)
    $config = Read-Config
    $reg = Read-Registry

    $vaults = @()
    if (-not [string]::IsNullOrEmpty($StatusPath)) {
        $full = [System.IO.Path]::GetFullPath($StatusPath)
        $vaults += @{ path = $full; state = (Get-FlockState -VaultPath $full) }
    } else {
        $regVaults = Get-Val -Map $reg -Key 'vaults'
        if ($null -ne $regVaults) {
            foreach ($v in $regVaults) {
                $p = [string](Get-Val -Map $v -Key 'path')
                if ([string]::IsNullOrEmpty($p)) { continue }
                $vaults += @{
                    path    = $p
                    state   = (Get-FlockState -VaultPath $p)
                    desired = [string](Get-Val -Map $v -Key 'desired')
                    lastLockedAt   = (Get-Val -Map $v -Key 'lastLockedAt')
                    lastUnlockedAt = (Get-Val -Map $v -Key 'lastUnlockedAt')
                    addedAt = (Get-Val -Map $v -Key 'addedAt')
                }
            }
        }
    }

    $publicConfig = $null
    if ($null -ne $config) {
        $pb = Get-Val -Map $config -Key 'pbkdf2'
        $arm = Get-Val -Map $config -Key 'autoRelockMinutes'
        # NOTE: verifierHex is intentionally never exposed.
        $publicConfig = @{
            algorithm         = [string](Get-Val -Map $pb -Key 'algorithm')
            iterations        = [int](Get-Val -Map $pb -Key 'iterations')
            saltHex           = [string](Get-Val -Map $pb -Key 'saltHex')
            autoRelockMinutes = [int]$(if ($null -ne $arm) { $arm } else { 15 })
            createdAt         = [string](Get-Val -Map $config -Key 'createdAt')
        }
    }

    $integrity = Get-KitIntegrity
    $tasks = Get-TaskStates

    Complete-Json -Result @{
        command    = 'status'
        flockRoot  = $script:FlockRoot
        scriptPath = $script:ScriptPath
        config     = $publicConfig
        vaults     = $vaults
        tasks      = $tasks
        integrity  = $integrity
        host       = @{ user = [Environment]::UserName; machine = [Environment]::MachineName; psVersion = $PSVersionTable.PSVersion.ToString() }
    }
}

function Invoke-FlockAudit {
    param([int]$Count)
    $tail = Read-AuditTail -Count $Count
    Complete-Json -Result @{ command = 'audit'; entries = $tail }
}

function Invoke-FlockRepair {
    param([string]$RepairPath)
    if ([string]::IsNullOrEmpty($RepairPath)) { Fail -Code 'USAGE' -Message 'repair requires -Path' -Exit 1 }
    $full = [System.IO.Path]::GetFullPath($RepairPath)
    $slug = Get-PathSlug -VaultPath $full
    $aclBackup = Join-Path $script:BackupDir ($slug + '.acl')
    if (-not [System.IO.File]::Exists($aclBackup)) {
        Fail -Code 'NOBACKUP' -Message ('no DACL backup found for ' + $full) -Exit 1
    }
    $parent = Split-Path -Parent $full
    $code = Invoke-Icacls -Argv @($parent, '/restore', $aclBackup)
    if ($code -ne 0) {
        Fail -Code 'REPAIR' -Message ('icacls /restore failed (exit ' + $code + ')') -Exit 3
    }
    Write-Audit -Event 'repair' -Level 'warn' -Data @{ path = $full }
    Complete-Json -Result @{ command = 'repair'; path = $full; state = (Get-FlockState -VaultPath $full) }
}

function Invoke-FlockUninstall {
    param([switch]$AssumeYes)
    $config = Read-Config
    if ($null -eq $config) {
        Fail -Code 'NOCONFIG' -Message 'FLOCK is not initialized on this machine' -Exit 1
    }
    # Safety: refuse to uninstall while any vault is locked.
    $reg = Read-Registry
    $locked = @()
    $vaults = Get-Val -Map $reg -Key 'vaults'
    if ($null -ne $vaults) {
        foreach ($v in $vaults) {
            $p = [string](Get-Val -Map $v -Key 'path')
            if ([string]::IsNullOrEmpty($p)) { continue }
            if ((Get-FlockState -VaultPath $p) -eq 'locked') { $locked += $p }
        }
    }
    if ($locked.Count -gt 0) {
        Fail -Code 'LOCKED' -Message ('unlock all vaults before uninstalling: ' + ($locked -join '; ')) -Exit 1
    }
    if (-not $AssumeYes) {
        if ($Json) { Fail -Code 'CONFIRM' -Message 'pass -Yes to confirm uninstall' -Exit 1 }
        $answer = Read-Host 'Remove FLOCK config, logs and tasks (vaults stay unlocked and untouched)? (y/N)'
        if ($answer -notmatch '^[Yy]') { Out-Info 'aborted'; exit 0 }
    }
    $null = Remove-AutoRelockTimer
    $null = Remove-BootRelockTask
    foreach ($rel in @($script:ConfigFile, $script:RegistryFile, $script:ManifestFile)) {
        if ([System.IO.File]::Exists($rel)) { [System.IO.File]::Delete($rel) }
    }
    try {
        if (Test-Path -LiteralPath $script:LogDir) { Remove-Item -LiteralPath $script:LogDir -Recurse -Force }
    } catch { }
    Write-Audit -Event 'uninstall' -Level 'warn' -Data @{ }
    Complete-Json -Result @{ command = 'uninstall'; removedConfig = $true; note = 'delete the FLOCK folder to remove scripts and assets' }
}
#endregion

# ============================================================================
#region Selftest
# ============================================================================
function Invoke-FlockSelftest {
    <#
    Runs an isolated end-to-end test in a TEMP directory with its own config.
    Never touches the real config, registry, vaults or scheduled tasks.
    #>
    $script:NoExit = $true
    $script:SelfTestMode = $true

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('flock-selftest-' + [Guid]::NewGuid().ToString('N'))
    $tempConfig = Join-Path $tempRoot 'config'
    [System.IO.Directory]::CreateDirectory($tempConfig) | Out-Null
    $vault = Join-Path $tempRoot 'vault'
    [System.IO.Directory]::CreateDirectory($vault) | Out-Null

    # Point the script-global paths at the temp config
    $script:ConfigDir    = $tempConfig
    $script:ConfigFile   = Join-Path $tempConfig 'flock-config.json'
    $script:RegistryFile = Join-Path $tempConfig 'vaults.json'
    $script:BackupDir    = Join-Path $tempConfig 'dacl-backups'
    $script:AuditFile    = Join-Path $tempRoot 'audit.jsonl'
    $script:ManifestFile = Join-Path $tempConfig 'kit-manifest.json'

    function Add-Result {
        param([string]$Id, [string]$Name, [bool]$Ok, [string]$Detail)
        $script:SelfR += ,@{ id = $Id; name = $Name; status = $(if ($Ok) { 'pass' } else { 'fail' }); detail = $Detail }
        if ($Ok) { $script:SelfP = $script:SelfP + 1 } else { $script:SelfF = $script:SelfF + 1 }
    }
    $script:SelfR = @(); $script:SelfP = 0; $script:SelfF = 0

    try {
        # --- Crypto KATs (three-way verified against Node + WebCrypto) ---
        $kat1 = Get-Pbkdf2Hex -Password 'flock-kat' -SaltBytes (ConvertFrom-Hex -Hex '000102030405060708090a0b0c0d0e0f') -Iter 4096
        Add-Result -Id 'ST01' -Name 'PBKDF2 KAT vector 1' -Ok ($kat1 -eq '468058A13BBA9D5620716F73AC36E50C80230161E430F2E15AF14F541E66E752') -Detail ('got ' + $kat1)
        $kat2 = Get-Pbkdf2Hex -Password 'correct horse battery staple' -SaltBytes (ConvertFrom-Hex -Hex 'deadbeefdeadbeefdeadbeefdeadbeef') -Iter 1000
        Add-Result -Id 'ST02' -Name 'PBKDF2 KAT vector 2' -Ok ($kat2 -eq '4DD64AA1F77CD3054A86E9784B1C0CD27FD4F1255854EB057A079A41667AFB48') -Detail ('got ' + $kat2)
        Add-Result -Id 'ST03' -Name 'Fixed-time compare: equal' -Ok (Compare-HexFixedTime -A $kat1 -B '468058A13BBA9D5620716F73AC36E50C80230161E430F2E15AF14F541E66E752') -Detail ''
        Add-Result -Id 'ST04' -Name 'Fixed-time compare: unequal' -Ok (-not (Compare-HexFixedTime -A $kat1 -B ('0000000000000000000000000000000000000000000000000000000000000000'))) -Detail ''
        Add-Result -Id 'ST05' -Name 'Hex roundtrip' -Ok (([BitConverter]::ToString((ConvertFrom-Hex -Hex '00FF10AB')) -replace '-', '') -eq '00FF10AB') -Detail ''

        # --- Guardrails (Assert-SafeVaultPath throws) ---
        $g1 = $false; try { $null = Assert-SafeVaultPath -VaultPath 'C:\' } catch { $g1 = $true }
        Add-Result -Id 'ST06' -Name 'Guardrail: drive root refused' -Ok $g1 -Detail ''
        $g2 = $false; try { $null = Assert-SafeVaultPath -VaultPath $env:SystemRoot } catch { $g2 = $true }
        Add-Result -Id 'ST07' -Name 'Guardrail: Windows dir refused' -Ok $g2 -Detail ''
        $g3 = $false; try { $null = Assert-SafeVaultPath -VaultPath ([Environment]::GetFolderPath('Desktop')) } catch { $g3 = $true }
        Add-Result -Id 'ST08' -Name 'Guardrail: Desktop root refused' -Ok $g3 -Detail ''
        $g4 = $false; try { $null = Assert-SafeVaultPath -VaultPath (Join-Path $vault 'sub') } catch { $g4 = $true }
        Add-Result -Id 'ST09' -Name 'Guardrail: missing path refused' -Ok $g4 -Detail ''

        # --- Config + registry roundtrip ---
        $probeSalt = '0123456789ABCDEF0123456789ABCDEF'
        $probeHash = 'AA112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF'
        Write-Config -Config @{
            version = 1
            pbkdf2  = @{ algorithm = 'PBKDF2-HMAC-SHA256'; iterations = 210000; saltHex = $probeSalt; verifierHex = $probeHash }
            autoRelockMinutes = 15
        }
        $cfgBack = Read-Config
        $pbBack = Get-Val -Map $cfgBack -Key 'pbkdf2'
        $cfgOk = ($null -ne $pbBack) -and ([string](Get-Val -Map $pbBack -Key 'verifierHex') -eq $probeHash)
        Add-Result -Id 'ST10' -Name 'Config roundtrip' -Ok $cfgOk -Detail ''

        # --- init (app-mode params, temp config) ---
        Invoke-FlockInit -PasswordHash $probeHash -Salt $probeSalt -Iterations 210000 -AutoRelockMinutes 15 -Force | Out-Null
        Add-Result -Id 'ST11' -Name 'init (temp config)' -Ok ([System.IO.File]::Exists($script:ConfigFile)) -Detail ''

        # --- Lock / deny / unlock on the temp vault ---
        $fileA = Join-Path $vault 'alpha.txt'
        $fileB = Join-Path $vault 'nested\beta.txt'
        [System.IO.Directory]::CreateDirectory((Split-Path -Parent $fileB)) | Out-Null
        [System.IO.File]::WriteAllText($fileA, 'flock-selftest-alpha')
        [System.IO.File]::WriteAllText($fileB, 'flock-selftest-beta')

        $before = Get-FlockState -VaultPath $vault
        $code = Invoke-Icacls -Argv @($vault, '/deny', $script:DenyAce)
        $after = Get-FlockState -VaultPath $vault
        $blocked = Test-ChildAccess -VaultPath $vault
        Add-Result -Id 'ST12' -Name 'Lock: deny ACE applied' -Ok (($before -eq 'unlocked') -and ($after -eq 'locked') -and ($code -eq 0)) -Detail ('before=' + $before + ' after=' + $after + ' exit=' + $code)
        Add-Result -Id 'ST13' -Name 'Lock: child listing denied' -Ok $blocked -Detail ('blocked=' + $blocked)

        $readDenied = $false
        try { $null = [System.IO.File]::ReadAllText($fileA) } catch [System.UnauthorizedAccessException] { $readDenied = $true }
        Add-Result -Id 'ST14' -Name 'Lock: file read denied' -Ok $readDenied -Detail ''

        $writeDenied = $false
        try { [System.IO.File]::WriteAllText((Join-Path $vault 'evil.txt'), 'x') } catch [System.UnauthorizedAccessException] { $writeDenied = $true }
        Add-Result -Id 'ST15' -Name 'Lock: file write denied' -Ok $writeDenied -Detail ''

        # Wrong credential must fail; right credential must pass
        $wrongOk = Test-Credential -Config (Read-Config) -VerifyHash ('FF' * 32)
        Add-Result -Id 'ST16' -Name 'Credential: wrong verifier rejected' -Ok (-not $wrongOk) -Detail ''
        $rightOk = Test-Credential -Config (Read-Config) -VerifyHash $probeHash
        Add-Result -Id 'ST17' -Name 'Credential: correct verifier accepted' -Ok $rightOk -Detail ''

        # Owner unlock without elevation
        $code2 = Invoke-Icacls -Argv @($vault, '/remove:d', ('*' + $script:DenySid))
        $unlocked = (Get-FlockState -VaultPath $vault) -eq 'unlocked'
        Add-Result -Id 'ST18' -Name 'Unlock: owner removed deny (no elevation)' -Ok ($unlocked -and $code2 -eq 0) -Detail ('exit=' + $code2)
        $contentBack = $false
        try { $contentBack = ([System.IO.File]::ReadAllText($fileA) -eq 'flock-selftest-alpha') } catch { }
        Add-Result -Id 'ST19' -Name 'Unlock: content intact' -Ok $contentBack -Detail ''

        # DACL backup roundtrip
        $slug = Get-PathSlug -VaultPath $vault
        $code3 = Invoke-Icacls -Argv @($vault, '/save', (Join-Path $script:BackupDir ($slug + '.acl')))
        $saved = [System.IO.File]::Exists((Join-Path $script:BackupDir ($slug + '.acl')))
        Add-Result -Id 'ST20' -Name 'DACL backup written' -Ok ($saved -and $code3 -eq 0) -Detail ''

        # Icon asset present
        $icoPath = Join-Path $script:AssetsDir 'lock.ico'
        Add-Result -Id 'ST21' -Name 'Padlock icon asset present' -Ok ([System.IO.File]::Exists($icoPath)) -Detail $icoPath
    }
    finally {
        if (-not $Keep) {
            try { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue } catch { }
        }
        $script:NoExit = $false
        $script:SelfTestMode = $false
        # The 'selftest' summary audit line below fires AFTER the sandbox is
        # gone — repoint the audit file back to the REAL log so it lands there
        # instead of trying to append into the deleted temp tree.
        $script:AuditFile = Join-Path $script:FlockRoot ('logs' + [char]92 + 'audit.jsonl')
    }

    Write-Audit -Event 'selftest' -Level 'info' -Data @{ passed = $script:SelfP; failed = $script:SelfF }
    if ($Json) {
        $script:ExitCode = 0
        Complete-Json -Result @{
            command = 'selftest'; total = $script:SelfR.Count
            passed = $script:SelfP; failed = $script:SelfF
            results = $script:SelfR; tempRoot = $tempRoot; kept = [bool]$Keep
        }
        exit 0
    } else {
        Out-Info ('FLOCK selftest: ' + $script:SelfP + ' passed, ' + $script:SelfF + ' failed')
        exit $(if ($script:SelfF -gt 0) { 3 } else { 0 })
    }
}
#endregion

# ============================================================================
#region Main dispatch
# ============================================================================
try {
    switch ($Command) {
        'help' {
            $help = @"
FLOCK - Folder Lock (Tier-1 NTFS ACL sentry)

  flock.ps1 init          -PasswordHash <hex> -Salt <hex> -Iterations <n> [-AutoRelockMinutes n] [-Force]
                           (or: flock.ps1 init -Prompt)
  flock.ps1 set-password  -VerifyHash <old> -NewPasswordHash <new> -NewSalt <hex> -Iterations <n>
                           (or: flock.ps1 set-password -Prompt)
  flock.ps1 lock          -Path <folder> [-OneDriveAcknowledged]
  flock.ps1 unlock        -Path <folder> -VerifyHash <hex> [-Permanent]
                           (or: flock.ps1 unlock -Path <folder> -Prompt)
  flock.ps1 status        [-Path <folder>]
  flock.ps1 list
  flock.ps1 relock-all
  flock.ps1 repair        -Path <folder>    (restore saved DACL)
  flock.ps1 selftest      [-Keep]
  flock.ps1 audit         [-Count n]
  flock.ps1 uninstall     [-Yes]

Add -Json for a single-line machine-readable result on stdout.
"@
            if ($Json) { Complete-Json -Result @{ command = 'help'; text = $help } }
            else { Write-Output $help; exit 0 }
        }
        'init'          { Invoke-FlockInit -PasswordHash $PasswordHash -Salt $Salt -Iterations $Iterations -AutoRelockMinutes $AutoRelockMinutes -Prompt:$Prompt -Force:$Force }
        'set-password'  { Invoke-FlockSetPassword -VerifyHash $VerifyHash -NewPasswordHash $NewPasswordHash -NewSalt $Salt -NewIterations $Iterations -Prompt:$Prompt }
        'lock'          { Invoke-FlockLock -VaultPath $Path -AllowOneDrive:$OneDriveAcknowledged }
        'unlock'        { Invoke-FlockUnlock -VaultPath $Path -VerifyHash $VerifyHash -Permanent:$Permanent -Prompt:$Prompt }
        'status'        { Invoke-FlockStatus -StatusPath $Path }
        'list'          { Invoke-FlockStatus -StatusPath $null }
        'relock-all'    { Invoke-FlockRelockAll }
        'repair'        { Invoke-FlockRepair -RepairPath $Path }
        'selftest'      { Invoke-FlockSelftest }
        'audit'         { Invoke-FlockAudit -Count 50 }
        'uninstall'     { Invoke-FlockUninstall -AssumeYes:$Yes }
    }
    exit $script:ExitCode
}
catch {
    $msg = $_.Exception.Message
    Write-Audit -Event 'error' -Level 'error' -Data @{ command = $Command; message = $msg }
    Fail -Code 'RUNTIME' -Message $msg -Exit 3
}
