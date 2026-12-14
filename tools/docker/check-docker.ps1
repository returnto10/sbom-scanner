#Requires -Version 5.1
<#
.SYNOPSIS
    Verify a Docker Desktop + WSL2 setup before starting the D1 milestone.

.DESCRIPTION
    Prints a PASS / WARN / FAIL line per check and exits non-zero if any check
    fails. Read-only: it never installs, starts or removes anything, with one
    exception - the optional -Smoke switch runs "docker run --rm hello-world".

.PARAMETER WslDataRoot
    Expected WSL disk image location. Default: D:\Docker\WSL

.PARAMETER Smoke
    Also run "docker run --rm hello-world" (needs network access).

.PARAMETER SkipWsl
    Skip the WSL checks (use when wsl.exe is blocked by policy).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\docker\check-docker.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\docker\check-docker.ps1 -Smoke

.NOTES
    Exit codes: 0 all checks passed, 1 at least one check failed.
#>
[CmdletBinding()]
param(
    [string]$WslDataRoot = 'D:\Docker\WSL',
    [switch]$Smoke,
    [switch]$SkipWsl
)

$ErrorActionPreference = 'Continue'

$script:PassCount = 0
$script:WarnCount = 0
$script:FailCount = 0

function Write-Head {
    param([string]$Text)
    Write-Host ('--- {0} ---' -f $Text) -ForegroundColor Cyan
}

function Format-Detail {
    param([string]$Text)
    if (-not $Text) { return '' }
    $flat = (($Text -split "`r?`n") | Where-Object { $_.Trim() } | Select-Object -First 3) -join ' / '
    if ($flat.Length -gt 300) { $flat = $flat.Substring(0, 300) + ' ...' }
    return $flat
}

function Add-Pass {
    param([string]$Name, [string]$Detail)
    $script:PassCount++
    Write-Host ('  [PASS] {0}' -f $Name) -ForegroundColor Green
    if ($Detail) { Write-Host ('         {0}' -f (Format-Detail $Detail)) -ForegroundColor DarkGray }
}

function Add-Warn {
    param([string]$Name, [string]$Detail)
    $script:WarnCount++
    Write-Host ('  [WARN] {0}' -f $Name) -ForegroundColor Yellow
    if ($Detail) { Write-Host ('         {0}' -f (Format-Detail $Detail)) -ForegroundColor DarkGray }
}

function Add-Fail {
    param([string]$Name, [string]$Detail)
    $script:FailCount++
    Write-Host ('  [FAIL] {0}' -f $Name) -ForegroundColor Red
    if ($Detail) { Write-Host ('         {0}' -f (Format-Detail $Detail)) -ForegroundColor DarkGray }
}

function Add-Skip {
    param([string]$Name, [string]$Detail)
    Write-Host ('  [SKIP] {0}' -f $Name) -ForegroundColor DarkGray
    if ($Detail) { Write-Host ('         {0}' -f $Detail) -ForegroundColor DarkGray }
}

function Invoke-Native {
    param([string]$Exe, [string[]]$Arguments)
    $out = & $Exe @Arguments 2>&1
    return [pscustomobject]@{ Output = ($out | Out-String).Trim(); Code = $LASTEXITCODE }
}

# wsl.exe emits UTF-16 by default, which PowerShell 5.1 decodes as the active
# code page and turns into mojibake. WSL_UTF8 plus a UTF-8 console decode fixes it.
function Invoke-Wsl {
    param([string[]]$Arguments)

    $wsl = Join-Path $env:SystemRoot 'System32\wsl.exe'
    $previousEncoding = [Console]::OutputEncoding
    $previousUtf8 = $env:WSL_UTF8
    $env:WSL_UTF8 = '1'
    try {
        [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
        $lines = & $wsl @Arguments 2>&1
        $code = $LASTEXITCODE
        $text = (($lines | Out-String).Trim()) -replace "`0", ''
        return [pscustomobject]@{ Output = $text; Code = $code }
    }
    finally {
        [Console]::OutputEncoding = $previousEncoding
        if ($null -eq $previousUtf8) {
            Remove-Item Env:\WSL_UTF8 -ErrorAction SilentlyContinue
        }
        else {
            $env:WSL_UTF8 = $previousUtf8
        }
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

function Test-VersionAtLeast {
    param([string]$Actual, [int[]]$Minimum)
    $parts = $Actual -split '\.'
    for ($i = 0; $i -lt $Minimum.Count; $i++) {
        $have = 0
        if ($i -lt $parts.Count) { [void][int]::TryParse($parts[$i], [ref]$have) }
        if ($have -gt $Minimum[$i]) { return $true }
        if ($have -lt $Minimum[$i]) { return $false }
    }
    return $true
}

Write-Host 'Docker readiness check for SBOM D1'
Write-Host ('host: {0}' -f $env:COMPUTERNAME)

# ---------------------------------------------------------------- docker cli
Write-Head 'Docker CLI'

function Resolve-DockerCli {
    $cmd = Get-Command docker -ErrorAction SilentlyContinue
    if ($null -ne $cmd) {
        return [pscustomobject]@{ Path = $cmd.Source; OnPath = $true }
    }
    $candidates = @()
    $key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Docker Desktop'
    if (Test-Path -LiteralPath $key) {
        $loc = (Get-ItemProperty -LiteralPath $key).InstallLocation
        if ($loc) { $candidates += (Join-Path $loc 'resources\bin\docker.exe') }
    }
    if ($env:ProgramFiles) { $candidates += (Join-Path $env:ProgramFiles 'Docker\Docker\resources\bin\docker.exe') }
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) {
            return [pscustomobject]@{ Path = $candidate; OnPath = $false }
        }
    }
    return $null
}

$dockerCmd = Resolve-DockerCli
if ($null -eq $dockerCmd) {
    Add-Fail 'docker command not found' 'Docker Desktop is not installed; run .\tools\docker\install-docker.ps1'
    $hasCli = $false
}
else {
    $hasCli = $true
    $dockerExe = $dockerCmd.Path
    if ($dockerCmd.OnPath) {
        Add-Pass 'cli on PATH' $dockerExe
    }
    else {
        Add-Warn 'cli not on PATH yet' ('found at {0}; open a new terminal to inherit the updated PATH' -f $dockerExe)
    }

    $ver = Invoke-Native -Exe $dockerExe -Arguments @('--version')
    if ($ver.Code -eq 0) {
        Add-Pass 'docker cli' $ver.Output
    }
    else {
        Add-Fail 'docker --version failed' $ver.Output
    }

    $compose = Invoke-Native -Exe $dockerExe -Arguments @('compose', 'version')
    if ($compose.Code -eq 0) {
        Add-Pass 'compose plugin' ($compose.Output -split "`n" | Select-Object -First 1)
    }
    else {
        Add-Fail 'docker compose version failed' $compose.Output
    }
}

# ------------------------------------------------------------------- daemon
Write-Head 'Docker engine'

if ($hasCli) {
    $server = Invoke-Native -Exe $dockerExe -Arguments @('version', '--format', '{{.Server.Version}}')
    if ($server.Code -eq 0 -and $server.Output) {
        Add-Pass 'engine reachable' ('server ' + $server.Output.Trim())
        $daemonUp = $true
    }
    else {
        Add-Fail 'engine not reachable' 'start Docker Desktop and wait for the whale icon to stop animating'
        $daemonUp = $false
    }
}
else {
    Add-Skip 'engine reachable' 'no cli'
    $daemonUp = $false
}

if ($daemonUp) {
    $info = Invoke-Native -Exe $dockerExe -Arguments @('info', '--format', '{{json .}}')
    if ($info.Code -eq 0) {
        try {
            $parsed = $info.Output | ConvertFrom-Json
            Add-Pass 'engine info' ('os={0} server={1} cpus={2} root={3}' -f $parsed.OSType, $parsed.ServerVersion, $parsed.NCPU, $parsed.DockerRootDir)
            if ($parsed.OSType -eq 'linux') {
                Add-Pass 'linux containers' 'WSL2 backend active'
            }
            else {
                Add-Warn 'container os is not linux' ('got ' + $parsed.OSType + '; switch Docker Desktop to Linux containers')
            }
        }
        catch {
            Add-Warn 'could not parse docker info' $info.Output
        }
    }
    else {
        Add-Fail 'docker info failed' $info.Output
    }
}

# ---------------------------------------------------------------------- wsl
Write-Head 'WSL2 backend'

if ($SkipWsl) {
    Add-Skip 'wsl checks' 'skipped by request (-SkipWsl)'
}
else {
    $wslPath = Join-Path $env:SystemRoot 'System32\wsl.exe'
    if (-not (Test-Path -LiteralPath $wslPath)) {
        Add-Fail 'wsl.exe not found' 'enable the Microsoft-Windows-Subsystem-Linux feature'
    }
    else {
        try {
            $version = Invoke-Wsl -Arguments @('--version')
            $text = $version.Output
            if ($version.Code -eq 0 -and $text -match '(\d+)\.(\d+)\.(\d+)') {
                $wslVersion = '{0}.{1}.{2}' -f $Matches[1], $Matches[2], $Matches[3]
                if (Test-VersionAtLeast -Actual $wslVersion -Minimum @(2, 1, 5)) {
                    Add-Pass 'wsl version' ($wslVersion + ' (needs 2.1.5 or newer)')
                }
                else {
                    Add-Fail 'wsl is too old' ($wslVersion + '; run "wsl --update" as administrator')
                }
            }
            else {
                Add-Warn 'could not read wsl version' ($text -split "`r?`n" | Select-Object -First 1)
            }

            $list = Invoke-Wsl -Arguments @('-l', '-v')
            $listText = $list.Output
            if ($list.Code -eq 0) {
                if ($listText -match 'docker-desktop') {
                    $rows = ($listText -split "`r?`n" | Where-Object { $_ -match 'docker-desktop' } | ForEach-Object { $_.Trim() }) -join ' | '
                    Add-Pass 'docker-desktop distro present' $rows
                }
                else {
                    Add-Warn 'docker-desktop distro missing' 'start Docker Desktop once so it can create it'
                }
            }
            else {
                $first = ($listText -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 1)
                Add-Warn 'wsl -l -v failed' $first
            }
        }
        catch {
            $reason = ($_.Exception.Message -split "`r?`n")[0]
            Add-Warn 'wsl.exe could not be run' ('blocked or failed: ' + $reason.Trim())
        }
    }
}

# ------------------------------------------------------------- disk layout
Write-Head 'Disk layout'

# Docker 4.10x lays the data root out as main\ext4.vhdx plus disk\docker_data.vhdx;
# older builds used docker-desktop\ext4.vhdx. Accept both, report what is there.
$imageCandidates = @(
    (Join-Path $WslDataRoot 'main\ext4.vhdx'),
    (Join-Path $WslDataRoot 'docker-desktop\ext4.vhdx'),
    (Join-Path $WslDataRoot 'disk\docker_data.vhdx')
)
$foundImages = @()
foreach ($candidate in $imageCandidates) {
    if (Test-Path -LiteralPath $candidate) {
        $img = Get-Item -LiteralPath $candidate
        $foundImages += ('{0} ({1} MB)' -f $img.FullName, [math]::Round($img.Length / 1MB))
    }
}
if ($foundImages.Count -gt 0) {
    Add-Pass 'wsl images under the data root' ($foundImages -join ' ; ')
}
else {
    Add-Warn 'no wsl image under the data root' ('{0}; start the engine once, or the data root did not take effect' -f $WslDataRoot)
}

$legacyDirs = @(
    (Join-Path $env:LOCALAPPDATA 'Docker\wsl'),
    (Join-Path $env:LOCALAPPDATA 'Docker\Docker\wsl')
)
foreach ($legacyDir in $legacyDirs) {
    if (Test-Path -LiteralPath $legacyDir) {
        $stray = Get-ChildItem -LiteralPath $legacyDir -Recurse -Filter '*.vhdx' -ErrorAction SilentlyContinue
        if ($stray) {
            Add-Warn 'wsl image also sits on the system drive' (($stray | ForEach-Object { $_.FullName }) -join ' ; ')
        }
    }
}

$free = Get-DriveFreeGB -Path $WslDataRoot
if ($free -lt 0) {
    Add-Warn 'cannot read free space' $WslDataRoot
}
elseif ($free -lt 20) {
    Add-Warn 'low free space for images' ('{0} GB free on the wsl data drive' -f $free)
}
else {
    Add-Pass 'free space for images' ('{0} GB' -f $free)
}

# ------------------------------------------------------------------- ports
Write-Head 'Ports reserved by D1'

foreach ($port in @(5432, 5433)) {
    $listener = $null
    try {
        $listener = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction Stop
    }
    catch {
        $listener = $null
    }
    if ($listener) {
        $owner = ($listener | Select-Object -First 1).OwningProcess
        $procName = 'unknown'
        try { $procName = (Get-Process -Id $owner -ErrorAction Stop).ProcessName } catch { }
        Add-Warn ('port {0} already in use' -f $port) ('pid {0} ({1}); compose will fail to bind' -f $owner, $procName)
    }
    else {
        Add-Pass ('port {0} free' -f $port) 'available for the postgres service'
    }
}

# ------------------------------------------------------------------- smoke
Write-Head 'Smoke test'

if (-not $Smoke) {
    Add-Skip 'hello-world container' 'pass -Smoke to run it'
}
elseif (-not $daemonUp) {
    Add-Skip 'hello-world container' 'engine not reachable'
}
else {
    $run = Invoke-Native -Exe $dockerExe -Arguments @('run', '--rm', 'hello-world')
    if ($run.Code -eq 0 -and $run.Output -match 'Hello from Docker') {
        Add-Pass 'hello-world container' 'pull, create, run, remove all succeeded'
    }
    else {
        $tail = (($run.Output -split "`n") | Select-Object -First 6) -join ' '
        Add-Fail 'hello-world container failed' $tail
    }
}

# ------------------------------------------------------------------ summary
Write-Host ('summary: {0} passed, {1} warnings, {2} failed' -f $script:PassCount, $script:WarnCount, $script:FailCount) -ForegroundColor Cyan

if ($script:FailCount -gt 0) {
    Write-Host 'D1 is not ready yet.' -ForegroundColor Red
    exit 1
}
if ($script:WarnCount -gt 0) {
    Write-Host 'D1 can start, review the warnings above.' -ForegroundColor Yellow
    exit 0
}
Write-Host 'D1 is ready.' -ForegroundColor Green
exit 0
