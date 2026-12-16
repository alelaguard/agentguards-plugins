<#
Is the AgentGuards company install working on this computer? (Windows)

Intune: use as the Win32 app's custom detection script. Intune counts the app as
installed only when the script exits 0 AND writes to standard output, so this prints
one line when the install works and nothing otherwise (the reason goes to the error
stream, which Intune logs but doesn't count).

Anything else: exit code 0 = installed and working, 1 = not.

It runs the installed program's `doctor --managed --offline`, which checks the files,
their permissions and the agent registrations without contacting the server, so it is
safe to run as often as Intune checks. For a live test of the laptop's key, run
  "C:\Program Files\AgentGuards\agentguards.exe" doctor --managed
#>
# ProgramW6432 is the real Program Files folder even in 32-bit PowerShell.
$pf = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
$dir = Join-Path $pf 'AgentGuards'
$exe = Join-Path $dir 'agentguards.exe'
# The program finds its folders through ProgramFiles, which 32-bit PowerShell sets to
# Program Files (x86): hand it the real one.
$env:ProgramFiles = $pf

if (-not (Test-Path -LiteralPath $exe) -or -not (Test-Path -LiteralPath (Join-Path $dir 'config.json'))) {
    [Console]::Error.WriteLine('AgentGuards: not installed')
    exit 1
}

$out = & $exe doctor --managed --offline 2>&1 | Out-String
if ($LASTEXITCODE -eq 0) {
    Write-Output 'AgentGuards company install: working'
    exit 0
}
[Console]::Error.WriteLine("AgentGuards: problem found`n$out")
exit 1
