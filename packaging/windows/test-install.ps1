# Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
# SPDX-License-Identifier: GPL-3.0-or-later

<#
.SYNOPSIS
Install test of the Windows installer: install, checks, upgrade, uninstall.

.DESCRIPTION
Runs the setup silently against a fake SoftEther VPN Server Developer Edition
service (SEVPNSERVERDEV), checks
the service, the web interface, adminip.txt, the configuration, the access
rights of the data folders, the log file and the Event Log, then upgrades
with the same setup and uninstalls. Then it opens the kept data folder to
writing by Users, replaces the fake service with a fake Stable Edition service
(SEVPNSERVER) in another folder, with a quoted ImagePath and an argument, and
installs again: the data folder must be moved aside and adminip.txt created
in the other folder. Exits with a non-zero code
at the first failed check or unexpected error, printing which.

Run it as administrator, with PowerShell 7, only on a disposable machine (the
CI runner) where neither SoftEther VPN Server nor softether-webadmin was ever
installed.

.PARAMETER Setup
Path of softether-webadmin-<version>-setup.exe.
#>
#Requires -Version 7
#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)]
    [string]$Setup
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Name = 'softether-webadmin'
$FakeDir = 'C:\fake softether'
$AdminIP = Join-Path $FakeDir 'adminip.txt'
# Second folder of the fake service, for the run with a quoted ImagePath.
$FakeDir2 = 'C:\fake softether x64'
$AdminIP2 = Join-Path $FakeDir2 'adminip.txt'
# Fake SoftEther services: Developer Edition, then (step 10) Stable Edition.
$DevService = 'SEVPNSERVERDEV'
$StableService = 'SEVPNSERVER'
$StableKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$StableService"
$DataDir = Join-Path $env:ProgramData $Name
$ConfigFile = Join-Path $DataDir 'config.toml'
$LogFile = Join-Path $DataDir 'log\softether-webadmin.log'
$EventKey = "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\$Name"
$ServiceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
$SessionManagerKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
$Exe = Join-Path $env:ProgramFiles "$Name\softether-webadmin.exe"
$ProgramDir = Join-Path $env:ProgramFiles "$Name\"
$Url = 'https://127.0.0.1:9443/login'
$SidSystem = 'S-1-5-18'
$SidAdmins = 'S-1-5-32-544'
# Users, Authenticated Users, Everyone.
$Forbidden = @('S-1-5-32-545', 'S-1-5-11', 'S-1-1-0')
# sc.exe exit code when the service does not exist.
$ErrorServiceDoesNotExist = 1060

$script:StepNumber = 0
$script:StepName = ''
$script:FakeCreated = $false
$script:SetupLogs = @()
$script:Failing = $false

function Step([int]$Number, [string]$Title) {
    $script:StepNumber = $Number
    $script:StepName = $Title
    Write-Host "== $Number. $Title"
}

function Ok([string]$Message) {
    Write-Host "ok: $Message"
}

function Remove-FakeSoftEther {
    if ($script:FakeCreated) {
        foreach ($service in @($DevService, $StableService)) {
            sc.exe delete $service *> $null
        }
        foreach ($dir in @($FakeDir, $FakeDir2)) {
            Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        }
        $script:FakeCreated = $false
    }
}

# Fail prints the failed check and the setup logs, removes the
# fake SoftEther service and exits with code 1. An error while it does so
# only ends the test sooner.
function Fail([string]$Message) {
    if ($script:Failing) { exit 1 }
    $script:Failing = $true
    Write-Host "FAIL: step $($script:StepNumber) ($($script:StepName)): $Message"
    try {
        foreach ($log in $script:SetupLogs) {
            if (Test-Path -LiteralPath $log) {
                Write-Host "--- $log"
                Get-Content -LiteralPath $log | Write-Host
            }
        }
    } catch {
        Write-Host "could not show the setup logs: $($_.Exception.Message)"
    }
    Remove-FakeSoftEther
    exit 1
}

# Wait-Until runs Condition every half second until it returns true, for up
# to Seconds. An exception counts as false.
function Wait-Until([scriptblock]$Condition, [int]$Seconds = 30) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ($true) {
        try {
            if (& $Condition) { return $true }
        } catch {
        }
        if ((Get-Date) -ge $deadline) { return $false }
        Start-Sleep -Milliseconds 500
    }
}

# Invoke-Silently runs a setup or uninstaller silently, with a log file, and
# returns its exit code.
function Invoke-Silently([string]$Exe, [string]$Log) {
    $script:SetupLogs += $Log
    $arguments = "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=`"$Log`""
    $p = Start-Process -FilePath $Exe -ArgumentList $arguments -Wait -PassThru
    return $p.ExitCode
}

function Get-ServiceStatus([string]$ServiceName) {
    $s = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -eq $s) { return '' }
    return [string]$s.Status
}

function Test-ServiceAbsent([string]$ServiceName) {
    sc.exe query $ServiceName *> $null
    return $LASTEXITCODE -eq $ErrorServiceDoesNotExist
}

function Get-Sha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

# Read-Shared reads a text file that another process may hold open for
# writing, such as the log file of the service.
function Read-Shared([string]$Path) {
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        $reader = [System.IO.StreamReader]::new($stream)
        return $reader.ReadToEnd()
    } finally {
        $stream.Dispose()
    }
}

# Get-AclSids returns the SIDs of the allow and deny entries of Path's DACL,
# explicit and inherited.
function Get-AclSids([string]$Path) {
    $acl = Get-Acl -LiteralPath $Path
    $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    return @($rules | ForEach-Object { $_.IdentityReference.Value })
}

# Assert-InstallerAcl checks what the installer sets on the data folder and on
# config.toml: a protected DACL with entries for SYSTEM and Administrators
# only, and Administrators as the owner.
function Assert-InstallerAcl {
    $wantSids = (@($SidSystem, $SidAdmins) | Sort-Object) -join ','
    foreach ($path in @($DataDir, $ConfigFile)) {
        $acl = Get-Acl -LiteralPath $path
        if (-not $acl.AreAccessRulesProtected) { Fail "$path inherits access rights from its parent" }
        $sids = @(Get-AclSids $path | Sort-Object -Unique)
        if (($sids -join ',') -ne $wantSids) {
            Fail "$path has entries for $($sids -join ', '), want only $SidSystem and $SidAdmins ($($acl.Sddl))"
        }
        $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        if ($owner -ne $SidAdmins) { Fail "$path is owned by $owner, want $SidAdmins" }
        Ok "$path`: protected, SYSTEM and Administrators only, owned by Administrators"
    }
}

# Assert-AdminIP checks that Path exists and that its only lines other than
# comments and blank lines are 127.0.0.1/32 and ::1/128, once each.
function Assert-AdminIP([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { Fail "$Path was not created" }
    $lines = @(Get-Content -LiteralPath $Path | ForEach-Object { $_.Trim() } |
        Where-Object { $_ -ne '' -and -not $_.StartsWith('#') })
    $got = (@($lines | Sort-Object) -join ',')
    $want = (@('127.0.0.1/32', '::1/128') | Sort-Object) -join ','
    if ($got -ne $want) { Fail "$Path allows '$($lines -join ', ')', want only 127.0.0.1/32 and ::1/128" }
}

# Get-UntrustedDirs returns the data folders the installer moved aside.
# Callers wrap it in @(), since PowerShell returns no array for no folder.
function Get-UntrustedDirs {
    Get-ChildItem -LiteralPath $env:ProgramData -Directory -Force -Filter "$Name.untrusted-*"
}

function Get-ServicePid {
    return [int](Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'").ProcessId
}

# Any unexpected error, such as a cmdlet failing under
# $ErrorActionPreference = 'Stop', fails the test like a failed check.
trap {
    Fail "unexpected error: $($_.Exception.Message)$([Environment]::NewLine)$($_.InvocationInfo.PositionMessage)"
}

$Setup = (Resolve-Path -LiteralPath $Setup).Path
$LogDir = [System.IO.Path]::GetTempPath()

Step 1 'fake SoftEther VPN Server service'
foreach ($service in @($DevService, $StableService)) {
    if ($null -ne (Get-Service -Name $service -ErrorAction SilentlyContinue)) {
        Fail "a $service service already exists: run this test only on a disposable machine without SoftEther VPN Server"
    }
}
if (-not (Test-ServiceAbsent $Name)) { Fail "the $Name service already exists" }
if (Test-Path -LiteralPath $DataDir) { Fail "$DataDir already exists" }
if (Test-Path -LiteralPath $FakeDir) { Fail "$FakeDir already exists" }
if (Test-Path -LiteralPath $FakeDir2) { Fail "$FakeDir2 already exists" }
if (@(Get-UntrustedDirs).Count -ne 0) { Fail "a $Name.untrusted-* folder already exists in $env:ProgramData" }
New-Item -ItemType Directory -Path $FakeDir | Out-Null
$script:FakeCreated = $true
sc.exe create $DevService binPath= "$FakeDir\vpnserver.exe" start= demand | Out-Host
if ($LASTEXITCODE -ne 0) { Fail "sc.exe create $DevService`: exit code $LASTEXITCODE" }
Ok "$DevService with binPath $FakeDir\vpnserver.exe, never started"

Step 2 'installation'
$code = Invoke-Silently $Setup (Join-Path $LogDir "$Name-install.log")
if ($code -ne 0) { Fail "setup exit code $code" }
Ok 'setup exit code 0'

Step 3 'service running, automatic start'
if (-not (Wait-Until { (Get-ServiceStatus $Name) -eq 'Running' })) {
    Fail "service status: '$(Get-ServiceStatus $Name)', want Running"
}
$startType = [string](Get-Service -Name $Name).StartType
if ($startType -ne 'Automatic') { Fail "service start type: $startType, want Automatic" }
Ok 'Running, Automatic'
$wantImage = "`"$Exe`" serve"
$image = Get-ItemPropertyValue -LiteralPath $ServiceKey -Name ImagePath
if ($image -ne $wantImage) { Fail "service ImagePath: $image, want $wantImage" }
$account = Get-ItemPropertyValue -LiteralPath $ServiceKey -Name ObjectName
if ($account -ne 'LocalSystem') { Fail "service account: $account, want LocalSystem" }
$failure = (sc.exe qfailure $Name | Out-String)
if ($LASTEXITCODE -ne 0) { Fail "sc.exe qfailure: exit code $LASTEXITCODE" }
if ($failure -notmatch 'RESET_PERIOD[^:]*:\s*86400\b' -or
    ([regex]::Matches($failure, 'RESTART\s*--\s*Delay\s*=\s*60000\b')).Count -ne 3) {
    Fail "recovery actions are not three restarts after 60000 ms with reset 86400 s: $failure"
}
$nonCrash = Get-ItemPropertyValue -LiteralPath $ServiceKey -Name FailureActionsOnNonCrashFailures
if ($nonCrash -ne 1) { Fail "FailureActionsOnNonCrashFailures: $nonCrash, want 1" }
Ok "ImagePath $image, LocalSystem, three restarts after 1 minute, also on error exits"

Step 4 'web interface'
$script:LastStatus = ''
$answered = Wait-Until {
    try {
        $r = Invoke-WebRequest -Uri $Url -SkipCertificateCheck -TimeoutSec 5
        $script:LastStatus = [string]$r.StatusCode
        return $r.StatusCode -eq 200
    } catch {
        $script:LastStatus = $_.Exception.Message
        return $false
    }
}
if (-not $answered) { Fail "GET $Url`: $($script:LastStatus), want 200" }
Ok "GET $Url -> 200"

Step 5 'adminip.txt and adminip_path'
Assert-AdminIP $AdminIP
$wantSetting = "adminip_path = '$AdminIP'"
if (@(Get-Content -LiteralPath $ConfigFile) -notcontains $wantSetting) {
    Fail "$ConfigFile has no line $wantSetting"
}
$installLog = Get-Content -LiteralPath (Join-Path $LogDir "$Name-install.log") -Raw
if (-not $installLog.Contains("$DevService ImagePath: $FakeDir\vpnserver.exe")) {
    Fail "the setup log does not say that $DevService was found"
}
Ok "$DevService found; $AdminIP loopback only; $wantSetting"

Step 6 'access rights of the data folders'
$paths = @(
    $DataDir,
    $ConfigFile,
    (Join-Path $DataDir 'state'),
    (Join-Path $DataDir 'state\tls\key.pem'),
    (Join-Path $DataDir 'log')
)
foreach ($path in $paths) {
    if (-not (Test-Path -LiteralPath $path)) { Fail "$path does not exist" }
    $sids = Get-AclSids $path
    foreach ($sid in $sids) {
        if ($Forbidden -contains $sid) { Fail "$path has an entry for $sid" }
    }
    Ok "$path`: no entry for Users, Authenticated Users or Everyone"
}
Assert-InstallerAcl

Step 7 'log file and Event Log'
if (-not (Test-Path -LiteralPath $LogFile)) { Fail "$LogFile does not exist" }
if (-not (Read-Shared $LogFile).Contains('"msg":"listening"')) { Fail "$LogFile has no `"msg`":`"listening`" line" }
Ok "$LogFile has the listening line"
try {
    Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = $Name } -MaxEvents 1 | Out-Null
} catch {
    Fail "no event from source $Name in the Application log: $($_.Exception.Message)"
}
Ok "Application log has events from $Name"

Step 8 'upgrade with the same setup'
# Give Users an explicit entry on the data folder, read-only (a writable one
# makes Setup move the folder aside, step 10), and full control of
# config.toml: the upgrade must remove both.
icacls $DataDir /grant '*S-1-5-32-545:(OI)(CI)RX' | Out-Host
if ($LASTEXITCODE -ne 0) { Fail "icacls /grant on $DataDir`: exit code $LASTEXITCODE" }
icacls $ConfigFile /grant '*S-1-5-32-545:F' | Out-Host
if ($LASTEXITCODE -ne 0) { Fail "icacls /grant on $ConfigFile`: exit code $LASTEXITCODE" }
foreach ($path in @($DataDir, $ConfigFile)) {
    if ((Get-AclSids $path) -notcontains 'S-1-5-32-545') { Fail "could not add an entry for Users to $path" }
}
Ok 'entry for Users added to the data folder and config.toml'
# Move the service to another account: the upgrade must set LocalSystem again.
# LocalService needs no password. (With --% and password= "", sc.exe printed
# its usage and exited with 1639 on the CI runner.)
& sc.exe config softether-webadmin obj= 'NT AUTHORITY\LocalService'
if ($LASTEXITCODE -ne 0) { Fail "sc.exe config obj= LocalService: exit code $LASTEXITCODE" }
$account = Get-ItemPropertyValue -LiteralPath $ServiceKey -Name ObjectName
if ($account -ne 'NT AUTHORITY\LocalService') { Fail "service account: $account, want NT AUTHORITY\LocalService before the upgrade" }
Ok 'service account set to NT AUTHORITY\LocalService'
$configHash = Get-Sha256 $ConfigFile
$adminIPHash = Get-Sha256 $AdminIP
$pidBefore = Get-ServicePid
if ($pidBefore -eq 0) { Fail 'the service has no process before the upgrade' }
$upgradeLog = Join-Path $LogDir "$Name-upgrade.log"
$code = Invoke-Silently $Setup $upgradeLog
if ($code -ne 0) { Fail "setup exit code $code" }
if (-not (Wait-Until { (Get-ServiceStatus $Name) -eq 'Running' })) {
    Fail "service status: '$(Get-ServiceStatus $Name)', want Running"
}
$pidAfter = Get-ServicePid
if ($pidAfter -eq 0 -or $pidAfter -eq $pidBefore) {
    Fail "service process $pidAfter after the upgrade, $pidBefore before: the service was not restarted"
}
$log = Get-Content -LiteralPath $upgradeLog -Raw
if (-not $log.Contains("sc.exe stop $Name")) { Fail "the upgrade log has no `"sc.exe stop $Name`"" }
if ($log -match 'replace on restart' -or $log.Contains('Need to restart Windows? Yes')) {
    Fail 'the upgrade replaced files only on the next restart'
}
if (-not $log.Contains('Need to restart Windows? No')) { Fail 'the upgrade log has no "Need to restart Windows? No"' }
$pending = (Get-ItemProperty -LiteralPath $SessionManagerKey -ErrorAction SilentlyContinue).PSObject.Properties['PendingFileRenameOperations']
if ($null -ne $pending -and
    @($pending.Value | Where-Object { ([string]$_).IndexOf($ProgramDir, [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count -gt 0) {
    Fail "PendingFileRenameOperations mentions $ProgramDir"
}
if ($log.Contains('was writable by other accounts') -or @(Get-UntrustedDirs).Count -ne 0) {
    Fail 'the upgrade moved the data folder aside'
}
$account = Get-ItemPropertyValue -LiteralPath $ServiceKey -Name ObjectName
if ($account -ne 'LocalSystem') { Fail "service account after the upgrade: $account, want LocalSystem" }
Ok "service stopped and restarted (process $pidBefore -> $pidAfter) as LocalSystem, no file left for the next restart"
if ((Get-Sha256 $ConfigFile) -ne $configHash) { Fail "$ConfigFile changed" }
if ((Get-Sha256 $AdminIP) -ne $adminIPHash) { Fail "$AdminIP changed" }
Ok 'config.toml and adminip.txt unchanged'
Assert-InstallerAcl

Step 9 'uninstallation'
$uninstaller = Join-Path $env:ProgramFiles "$Name\unins000.exe"
if (-not (Test-Path -LiteralPath $uninstaller)) { Fail "$uninstaller does not exist" }
$code = Invoke-Silently $uninstaller (Join-Path $LogDir "$Name-uninstall.log")
if ($code -ne 0) { Fail "uninstaller exit code $code" }
# The uninstaller runs a copy of itself: wait for its effects.
if (-not (Wait-Until { Test-ServiceAbsent $Name })) { Fail "the $Name service still exists" }
if (-not (Wait-Until { -not (Test-Path -LiteralPath $EventKey) })) { Fail "the Event Log source $Name still exists" }
if (-not (Test-Path -LiteralPath $ConfigFile)) { Fail "$ConfigFile was removed" }
if (-not (Test-Path -LiteralPath $AdminIP)) { Fail "$AdminIP was removed" }
# Also lets the copy of the uninstaller finish before step 10 installs again.
if (-not (Wait-Until { -not (Test-Path -LiteralPath $ProgramDir) })) { Fail "$ProgramDir still exists" }
Ok "service, Event Log source and $ProgramDir removed; config.toml and adminip.txt kept"

Step 10 'reinstall: open data folder, Stable Edition service with a quoted ImagePath and an argument'
# The kept data folder, closed by Setup, opened to writing by Users as one
# made by hand in ProgramData would be: Setup must move it aside.
icacls $DataDir /grant '*S-1-5-32-545:(OI)(CI)(W)' | Out-Host
if ($LASTEXITCODE -ne 0) { Fail "icacls /grant on $DataDir`: exit code $LASTEXITCODE" }
if ((Get-AclSids $DataDir) -notcontains 'S-1-5-32-545') { Fail "could not add an entry for Users to $DataDir" }
$oldConfigHash = Get-Sha256 $ConfigFile
Ok "$DataDir writable by Users"
# Only the Stable Edition service now, in another folder.
sc.exe delete $DevService | Out-Host
if ($LASTEXITCODE -ne 0) { Fail "sc.exe delete $DevService`: exit code $LASTEXITCODE" }
New-Item -ItemType Directory -Path $FakeDir2 | Out-Null
sc.exe create $StableService binPath= "$FakeDir2\vpnserver_x64.exe" start= demand | Out-Host
if ($LASTEXITCODE -ne 0) { Fail "sc.exe create $StableService`: exit code $LASTEXITCODE" }
# Setup reads the ImagePath from the registry: write it there, exactly.
$quotedImage = "`"$FakeDir2\vpnserver_x64.exe`" execsvc"
Set-ItemProperty -LiteralPath $StableKey -Name ImagePath -Value $quotedImage -Type ExpandString
$image = Get-ItemPropertyValue -LiteralPath $StableKey -Name ImagePath
if ($image -ne $quotedImage) { Fail "$StableService ImagePath: $image, want $quotedImage" }
Ok "$DevService removed; $StableService ImagePath $quotedImage"
$reinstallLog = Join-Path $LogDir "$Name-reinstall.log"
$code = Invoke-Silently $Setup $reinstallLog
if ($code -ne 0) { Fail "setup exit code $code" }
$moved = @(Get-UntrustedDirs)
if ($moved.Count -ne 1) { Fail "$($moved.Count) $Name.untrusted-* folders in $env:ProgramData, want 1" }
$movedDir = $moved[0].FullName
$movedConfig = Join-Path $movedDir 'config.toml'
if (-not (Test-Path -LiteralPath $movedConfig -PathType Leaf) -or (Get-Sha256 $movedConfig) -ne $oldConfigHash) {
    Fail "$movedConfig is not the earlier config.toml"
}
$log = Get-Content -LiteralPath $reinstallLog -Raw
$wantNote = "The existing data folder was writable by other accounts and was moved to $movedDir; check its config.toml before copying it back."
if (-not $log.Contains($wantNote)) { Fail "the setup log has no `"$wantNote`"" }
if (-not $log.Contains("Configuration: $ConfigFile")) { Fail "the setup log does not say that a new $ConfigFile was written" }
if (-not $log.Contains("$StableService ImagePath: $quotedImage")) { Fail "the setup log does not say that $StableService was found" }
Ok "$DataDir moved aside to $movedDir, and said so"
if (-not (Wait-Until { (Get-ServiceStatus $Name) -eq 'Running' })) {
    Fail "service status: '$(Get-ServiceStatus $Name)', want Running"
}
Ok 'service Running'
Assert-InstallerAcl
Assert-AdminIP $AdminIP2
$wantSetting = "adminip_path = '$AdminIP2'"
if (@(Get-Content -LiteralPath $ConfigFile) -notcontains $wantSetting) {
    Fail "$ConfigFile has no line $wantSetting"
}
Ok "$AdminIP2 loopback only; $wantSetting"

Step 11 'uninstallation again'
$code = Invoke-Silently $uninstaller (Join-Path $LogDir "$Name-uninstall2.log")
if ($code -ne 0) { Fail "uninstaller exit code $code" }
if (-not (Wait-Until { Test-ServiceAbsent $Name })) { Fail "the $Name service still exists" }
Ok 'service removed'

Step 12 'cleanup'
Remove-FakeSoftEther
Remove-Item -LiteralPath $DataDir -Recurse -Force
Remove-Item -LiteralPath $movedDir -Recurse -Force
Ok "fake $DevService and $StableService, $FakeDir, $FakeDir2, $DataDir and $movedDir removed"

Write-Host 'PASS'
exit 0
