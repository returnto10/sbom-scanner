#Requires -Version 5.1
<#
.SYNOPSIS
    Install Docker Desktop (WSL2 backend) with programs and WSL disk images on D:.

.DESCRIPTION
    One-shot installer for the D1 milestone. It performs, in order:
      1. privilege check and self-elevation (UAC prompt)
      2. preflight: Windows build, RAM, free space, virtualization support
      3. enable the two Windows features Docker needs (WSL + VM platform)
      4. download the official installer, verify its Authenticode signature
      5. silent install with --installation-dir and --wsl-default-data-root
      6. summary plus the exact manual steps that remain

    Idempotent: a cached installer is reused, an existing installation is
    detected and not overwritten unless -Force is given.

.PARAMETER InstallDir
    Program files location. Default: D:\Docker\Docker

.PARAMETER WslDataRoot
    Where the WSL distro disk images live. This is the part that grows.
    Default: D:\Docker\WSL

.PARAMETER DownloadDir
    Installer cache. Default: D:\Docker\install

.PARAMETER LogDir
    Transcript location. Default: <script dir>\logs

.PARAMETER SkipFeatureEnable
    Do not modify Windows optional features (use when IT manages them).

.PARAMETER PreflightOnly
    Run the checks and exit without changing anything.

.PARAMETER NoElevate
    Do not ask for administrator rights. Only useful together with
    -PreflightOnly, from a non-admin shell.

.PARAMETER Force
    Re-download the installer and re-run it even if Docker is present.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\docker\install-docker.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\docker\install-docker.ps1 -PreflightOnly

.NOTES
    Exit codes: 0 ok, 1 preflight failed, 2 download or signature failed,
    3 installer failed, 4 windows features just enabled and a restart is
    required before running the script again, 5 elevation cancelled.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = 'D:\Docker\Docker',
    [string]$WslDataRoot = 'D:\Docker\WSL',
    [string]$DownloadDir = 'D:\Docker\install',
    [string]$LogDir = '',
    [switch]$SkipFeatureEnable,
    [switch]$PreflightOnly,
    [switch]$NoElevate,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$InstallerUrl = 'https://desktop.docker.com/win/main/amd64/Docker%20Desktop%20Installer.exe'
$MinBuild = 22000
$MinRamGB = 8
$MinFreeGB = 20
$MinInstallerBytes = 250MB

function Write-Step {
    param([string]$Text)
    Write-Host ('=== {0} ===' -f $Text) -ForegroundColor Cyan
}

function Write-Ok {
    param([string]$Text)
    Write-Host ('  [ok]   {0}' -f $Text) -ForegroundColor Green
}

function Write-Note {
    param([string]$Text)
    Write-Host ('  [note] {0}' -f $Text) -ForegroundColor Gray
}

function Write-Warn2 {
    param([string]$Text)
    Write-Host ('  [warn] {0}' -f $Text) -ForegroundColor Yellow
}

function Write-Fail {
    param([string]$Text)
    Write-Host ('  [fail] {0}' -f $Text) -ForegroundColor Red
}

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-SelfElevate {
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $PSCommandPath))
    foreach ($key in $PSBoundParameters.Keys) {
        $value = $PSBoundParameters[$key]
        if ($value -is [System.Management.Automation.SwitchParameter]) {
            if ($value.IsPresent) { $argList += ('-{0}' -f $key) }
        }
        else {
            $argList += ('-{0}' -f $key)
            $argList += ('"{0}"' -f $value)
        }
    }
    Write-Host 'Administrator rights are required; a UAC prompt will appear.'
    try {
        $child = Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $argList -Wait -PassThru
        return [int]$child.ExitCode
    }
    catch {
        Write-Fail 'Elevation was cancelled. Nothing was changed.'
        return 5
    }
}

function Get-DriveFreeGB {
    param([string]$Path)
    if ($Path -match '^([A-Za-z]):') {
        $drive = Get-PSDrive -Name $Matches[1] -ErrorAction SilentlyContinue
        if ($null -ne $drive) { return [math]::Round($drive.Free / 1GB, 1) }
    }
    return -1
}

function Get-OsInfo {
    $os = Get-CimInstance Win32_OperatingSystem
    return [pscustomobject]@{
        Caption = $os.Caption
        Build   = [int]$os.BuildNumber
        RamGB   = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1)
    }
}

function Test-VirtualizationEnabled {
    $cs = Get-CimInstance Win32_ComputerSystem
    $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
    $hypervisorUp = [bool]$cs.HypervisorPresent
    $firmwareOn = [bool]$cpu.VirtualizationFirmwareEnabled
    return [pscustomobject]@{
        HypervisorRunning = $hypervisorUp
        FirmwareEnabled   = $firmwareOn
        Usable            = ($hypervisorUp -or $firmwareOn)
    }
}

function Enable-DockerFeature {
    param([string]$FeatureName)

    $feature = Get-WindowsOptionalFeature -Online -FeatureName $FeatureName
    if ($feature.State -eq 'Enabled') {
        Write-Ok ('{0} already enabled' -f $FeatureName)
        return $false
    }
    $dism = Join-Path $env:SystemRoot 'System32\dism.exe'
    Write-Note ('enabling {0} ...' -f $FeatureName)
    & $dism /online /enable-feature ('/featurename:{0}' -f $FeatureName) /all /norestart | Out-Host
    $code = $LASTEXITCODE
    if ($code -eq 0) {
        Write-Ok ('{0} enabled' -f $FeatureName)
        return $false
    }
    if ($code -eq 3010) {
        Write-Ok ('{0} enabled; restart required' -f $FeatureName)
        return $true
    }
    throw ('dism failed for {0} with exit code {1}' -f $FeatureName, $code)
}

function Get-DockerInstaller {
    param([string]$Destination)

    if ((Test-Path -LiteralPath $Destination) -and (-not $Force)) {
        $cached = Get-Item -LiteralPath $Destination
        if ($cached.Length -gt $MinInstallerBytes) {
            Write-Ok ('reusing cached installer, {0} MB' -f [math]::Round($cached.Length / 1MB))
            return $Destination
        }
        Write-Note 'cached file looks truncated, downloading again'
        Remove-Item -LiteralPath $Destination -Force
    }

    $curl = Join-Path $env:SystemRoot 'System32\curl.exe'
    if (-not (Test-Path -LiteralPath $curl)) { $curl = 'curl.exe' }
    Write-Note ('downloading {0}' -f $InstallerUrl)
    & $curl -L --fail --retry 3 --retry-delay 5 --silent --show-error -o $Destination $InstallerUrl
    if ($LASTEXITCODE -ne 0) { throw ('download failed, curl exit {0}' -f $LASTEXITCODE) }

    $file = Get-Item -LiteralPath $Destination
    if ($file.Length -lt $MinInstallerBytes) {
        throw ('downloaded file is only {0} bytes, refusing to run it' -f $file.Length)
    }
    Write-Ok ('downloaded {0} MB' -f [math]::Round($file.Length / 1MB))
    return $Destination
}

function Assert-InstallerSignature {
    param([string]$Path)

    $sig = Get-AuthenticodeSignature -LiteralPath $Path
    if ($sig.Status -ne 'Valid') {
        throw ('installer signature is {0}, expected Valid' -f $sig.Status)
    }
    $subject = $sig.SignerCertificate.Subject
    if ($subject -notmatch 'Docker') {
        throw ('unexpected signer: {0}' -f $subject)
    }
    Write-Ok ('signature valid, signer: {0}' -f ($subject -replace '^CN=', 'CN='))
}

function Get-InstalledDockerDir {
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Docker Desktop',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Docker Desktop'
    )
    foreach ($key in $keys) {
        if (Test-Path -LiteralPath $key) {
            $item = Get-ItemProperty -LiteralPath $key
            if ($item.PSObject.Properties.Name -contains 'InstallLocation' -and $item.InstallLocation) {
                return $item.InstallLocation
            }
        }
    }
    return $null
}

# --- main ---------------------------------------------------------------

# $PSScriptRoot is not populated while parameter defaults are evaluated,
# so resolve the log directory here instead.
if (-not $LogDir) {
    if ($PSScriptRoot) {
        $LogDir = Join-Path $PSScriptRoot 'logs'
    }
    else {
        $LogDir = Join-Path (Get-Location).Path 'logs'
    }
}
$scriptRoot = $PSScriptRoot
if (-not $scriptRoot) { $scriptRoot = (Get-Location).Path }

if (-not (Test-IsAdmin)) {
    if ($NoElevate) {
        Write-Warn2 'not elevated and -NoElevate given; continuing read-only, the install step will fail'
    }
    else {
        exit (Invoke-SelfElevate)
    }
}

if (-not (Test-Path -LiteralPath $LogDir)) {
    New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
}
$logFile = Join-Path $LogDir ('install-{0}.log' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
Start-Transcript -Path $logFile -Force | Out-Null

$exitCode = 0
$rebootNeeded = $false

try {
    Write-Step 'Target'
    Write-Host ('  install dir : {0}' -f $InstallDir)
    Write-Host ('  wsl data    : {0}' -f $WslDataRoot)
    Write-Host ('  downloads   : {0}' -f $DownloadDir)
    Write-Host ('  log         : {0}' -f $logFile)

    Write-Step 'Preflight'
    $os = Get-OsInfo
    Write-Note ('{0}, build {1}, {2} GB RAM' -f $os.Caption, $os.Build, $os.RamGB)

    $preflightOk = $true
    if ($os.Build -lt $MinBuild) {
        Write-Fail ('build {0} is below the required {1}' -f $os.Build, $MinBuild)
        $preflightOk = $false
    }
    else {
        Write-Ok ('Windows build {0} supported' -f $os.Build)
    }

    if ($os.RamGB -lt $MinRamGB) {
        Write-Fail ('{0} GB RAM, Docker needs at least {1} GB' -f $os.RamGB, $MinRamGB)
        $preflightOk = $false
    }
    else {
        Write-Ok ('{0} GB RAM' -f $os.RamGB)
    }

    $virt = Test-VirtualizationEnabled
    if (-not $virt.Usable) {
        Write-Fail 'hardware virtualization is off in BIOS/UEFI; enable VT-x/AMD-V first'
        $preflightOk = $false
    }
    elseif ($virt.HypervisorRunning) {
        Write-Ok 'a hypervisor is already running'
    }
    else {
        Write-Note 'firmware virtualization is on but no hypervisor is active; the feature step below covers it'
    }

    foreach ($path in @($InstallDir, $WslDataRoot, $DownloadDir)) {
        $free = Get-DriveFreeGB -Path $path
        if ($free -lt 0) {
            Write-Fail ('{0} does not point to a local drive letter' -f $path)
            $preflightOk = $false
        }
        elseif ($free -lt $MinFreeGB) {
            Write-Fail ('{0} has {1} GB free, need {2} GB' -f $path, $free, $MinFreeGB)
            $preflightOk = $false
        }
        else {
            Write-Ok ('{0} has {1} GB free' -f $path, $free)
        }
    }

    $existing = Get-InstalledDockerDir
    if ($existing) {
        if ($Force) {
            Write-Note ('Docker Desktop already at {0}; -Force given, will reinstall over it' -f $existing)
        }
        else {
            Write-Ok ('Docker Desktop already installed at {0}' -f $existing)
            Write-Note 'nothing to install; run check-docker.ps1 to verify it'
            exit 0
        }
    }

    if (-not $preflightOk) {
        Write-Fail 'preflight failed; nothing was changed'
        exit 1
    }

    if ($PreflightOnly) {
        Write-Ok 'preflight only; exiting without changes'
        exit 0
    }

    if (-not $SkipFeatureEnable) {
        Write-Step 'Windows features'
        if (Enable-DockerFeature -FeatureName 'Microsoft-Windows-Subsystem-Linux') { $rebootNeeded = $true }
        if (Enable-DockerFeature -FeatureName 'VirtualMachinePlatform') { $rebootNeeded = $true }
        if ($rebootNeeded) {
            Write-Fail 'Windows features were just enabled and need a restart before WSL can start'
            Write-Host '  1. Restart Windows.'
            Write-Host '  2. Run this script again; the cached installer is reused, so it is quick.'
            exit 4
        }
    }
    else {
        Write-Step 'Windows features'
        Write-Note 'skipped by request (-SkipFeatureEnable)'
    }

    Write-Step 'Download'
    foreach ($dir in @($InstallDir, $WslDataRoot, $DownloadDir)) {
        if (-not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Write-Ok ('created {0}' -f $dir)
        }
    }
    $installerPath = Join-Path $DownloadDir 'DockerDesktopInstaller.exe'
    try {
        Get-DockerInstaller -Destination $installerPath | Out-Null
        Assert-InstallerSignature -Path $installerPath
    }
    catch {
        Write-Fail $_.Exception.Message
        exit 2
    }

    Write-Step 'Install'
    $installerArgs = @(
        'install',
        '--quiet',
        '--accept-license',
        '--backend=wsl-2',
        ('--installation-dir={0}' -f $InstallDir),
        ('--wsl-default-data-root={0}' -f $WslDataRoot)
    )
    Write-Note ('running: {0} {1}' -f $installerPath, ($installerArgs -join ' '))
    $proc = Start-Process -FilePath $installerPath -ArgumentList $installerArgs -Wait -PassThru
    $installCode = [int]$proc.ExitCode
    if ($installCode -eq 0) {
        Write-Ok 'installer reported success'
    }
    elseif ($installCode -eq 3010) {
        Write-Ok 'installer reported success, restart required'
        $rebootNeeded = $true
    }
    else {
        Write-Fail ('installer exit code {0}' -f $installCode)
        exit 3
    }

    Write-Step 'Post-install'
    $dockerExe = Join-Path $InstallDir 'resources\bin\docker.exe'
    if (Test-Path -LiteralPath $dockerExe) {
        Write-Ok ('docker cli at {0}' -f $dockerExe)
    }
    else {
        Write-Warn2 ('expected cli not found at {0}; check the install dir' -f $dockerExe)
    }

    $wsl = Join-Path $env:SystemRoot 'System32\wsl.exe'
    if (Test-Path -LiteralPath $wsl) {
        $previousEncoding = [Console]::OutputEncoding
        $previousUtf8 = $env:WSL_UTF8
        $env:WSL_UTF8 = '1'
        try {
            [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
            $wslOut = & $wsl --set-default-version 2 2>&1
            $wslCode = $LASTEXITCODE
            if ($wslOut) { $wslOut | Out-Host }
        }
        finally {
            [Console]::OutputEncoding = $previousEncoding
            if ($null -eq $previousUtf8) { Remove-Item Env:\WSL_UTF8 -ErrorAction SilentlyContinue }
            else { $env:WSL_UTF8 = $previousUtf8 }
        }
        if ($wslCode -eq 0) { Write-Ok 'default WSL version set to 2' }
        else { Write-Note 'could not set WSL default version; finish it after the restart' }
    }

    Write-Step 'Summary'
    Write-Host '  Remaining manual steps:'
    if ($rebootNeeded) {
        Write-Host '   1. Restart Windows (required for the WSL features).'
    }
    else {
        Write-Host '   1. Open a NEW terminal so PATH picks up the docker cli.'
    }
    Write-Host '   2. Start "Docker Desktop" from the Start menu and accept the terms.'
    Write-Host '   3. Wait for the whale icon to settle, then verify:'
    Write-Host ('      powershell -ExecutionPolicy Bypass -File "{0}" -Smoke' -f (Join-Path $scriptRoot 'check-docker.ps1'))
    Write-Host '  Note: the docker-users group is only needed for Windows containers;'
    Write-Host '        Linux containers on WSL2 do not require it.'
    Write-Host ('  Log: {0}' -f $logFile)

    if ($rebootNeeded) { $exitCode = 4 }
}
catch {
    Write-Fail ('unhandled error: {0}' -f $_.Exception.Message)
    $exitCode = 1
}
finally {
    Stop-Transcript | Out-Null
}

exit $exitCode
