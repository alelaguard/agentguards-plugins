<#
AgentGuards company install for Windows, for IT tools that run a script as SYSTEM or
an administrator: an Intune Win32 app or platform script, SCCM/ConfigMgr, a GPO
startup script.

  powershell.exe -NoProfile -ExecutionPolicy Bypass -File deploy-agentguards.ps1 -InstallKey agi_...

Or set the AGENTGUARDS_INSTALL_KEY environment variable instead of -InstallKey.
-Agents claude-code,codex chooses the agents (default: both).
-OnlyManagedHooks also stops every non-company hook from running in those agents.

It downloads agentguards.exe for this computer from the GitHub release, refuses it
unless its SHA-256 matches the release's SHA256SUMS, and runs
`agentguards install --managed`. That enrolls the laptop (it gets its own key; the
install key is never saved), copies the program and the hook scripts into
C:\Program Files\AgentGuards, and registers them as managed hooks with Claude Code and
Codex. Nothing is left behind in temporary folders.

AGENTGUARDS_CLI_VERSION=0.4.3 (or -Version 0.4.3) pins a release; default: the latest.
Exit code: 0 = installed; anything else = not installed (the output says why).

Check a laptop with detect-agentguards.ps1. Remove it with:
  "C:\Program Files\AgentGuards\agentguards.exe" uninstall --managed

AGENTGUARDS_DOWNLOAD_BASE overrides where the program comes from, and -InstallerArgs
passes other options to `install --managed` (both used by tests).
#>
param(
    [string]$InstallKey = $env:AGENTGUARDS_INSTALL_KEY,
    [string]$Agents = '',
    [switch]$OnlyManagedHooks,
    [string]$Version = $env:AGENTGUARDS_CLI_VERSION,
    [string[]]$InstallerArgs = @()
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'  # Invoke-WebRequest is very slow with the progress bar

function Fail([string]$msg) {
    [Console]::Error.WriteLine("AgentGuards deploy: $msg")
    exit 1
}

# The install key goes to child processes in the environment, never on a command line,
# where any user on the computer could read it in the process list.
if ($InstallKey) { $env:AGENTGUARDS_INSTALL_KEY = $InstallKey.Trim() }

# Intune and SCCM may start 32-bit PowerShell on 64-bit Windows. There the system folders
# are redirected (Program Files (x86)), so start again as the 64-bit PowerShell.
if ($env:PROCESSOR_ARCHITEW6432 -and -not [Environment]::Is64BitProcess) {
    $ps = Join-Path $env:SystemRoot 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    $argv = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
    if ($Agents) { $argv += @('-Agents', $Agents) }
    if ($OnlyManagedHooks) { $argv += '-OnlyManagedHooks' }
    if ($Version) { $argv += @('-Version', $Version) }
    if ($InstallerArgs.Count) { $argv += '-InstallerArgs'; $argv += $InstallerArgs }
    & $ps @argv
    exit $LASTEXITCODE
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Fail 'run this as SYSTEM or an administrator (Intune: install behavior "System")'
}

# Windows PowerShell 5.1 may still default to TLS 1.0, which GitHub refuses.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }
$asset = "agentguards_windows_$arch.exe"
$repo = 'alelaguard/agentguards-plugins'
if ($env:AGENTGUARDS_DOWNLOAD_BASE) {
    $base = $env:AGENTGUARDS_DOWNLOAD_BASE
} elseif ($Version) {
    $base = "https://github.com/$repo/releases/download/cli-v$($Version.TrimStart('v'))"
} else {
    $base = "https://github.com/$repo/releases/latest/download"
}

# A folder only SYSTEM and administrators can change, so nobody can swap the program
# between the checksum test and running it.
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('agentguards-deploy-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
$code = 1
try {
    $icacls = Join-Path $env:SystemRoot 'System32\icacls.exe'
    & $icacls $tmp /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "couldn't lock down $tmp" }

    Write-Host "Downloading the AgentGuards installer for windows/$arch from $base ..."
    $exe = Join-Path $tmp $asset
    try {
        Invoke-WebRequest -UseBasicParsing -Uri "$base/$asset" -OutFile $exe
        Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS" -OutFile (Join-Path $tmp 'SHA256SUMS')
    } catch {
        Fail "download failed: $($_.Exception.Message)"
    }

    $expected = $null
    foreach ($line in Get-Content (Join-Path $tmp 'SHA256SUMS')) {
        $parts = $line -split '\s+', 2
        if ($parts.Count -eq 2 -and $parts[1].TrimStart('*') -eq $asset) { $expected = $parts[0].ToLower() }
    }
    if (-not $expected) { Fail "no checksum for $asset in SHA256SUMS" }
    $actual = (Get-FileHash -Algorithm SHA256 $exe).Hash.ToLower()
    if ($expected -ne $actual) { Fail "checksum mismatch for $asset - refusing to run it" }

    $installArgs = @('install', '--managed')
    if ($Agents) { $installArgs += @('--agents', $Agents) }
    if ($OnlyManagedHooks) { $installArgs += '--only-managed-hooks' }
    $installArgs += $InstallerArgs
    & $exe @installArgs
    $code = $LASTEXITCODE
} finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
exit $code
