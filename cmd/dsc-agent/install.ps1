# install.ps1 - install or upgrade the dsc-agent Windows service.
#
#   install.ps1 -ConfigTemplate <path> [-KeyFile <path>] [-BinaryPath <path>]
#
#   -ConfigTemplate  config.json for this site. Mandatory when the node has no
#                    config.json yet; an existing config.json is never overwritten.
#                    There is no built-in server URL.
#   -KeyFile         one-shot registration key file; the agent deletes it after
#                    reading. DSC_AGENT_KEY is accepted too. Without a key the node
#                    is not enrolled and the command to run is printed.
#   -BinaryPath      dsc-agent.exe to install (default: next to this script).
#   -ProgramDir, -DataDir   other directories, for the tests of this script only.
#
# Order: checks (nothing is changed), stop the service, copy the binary, write
# config.json, "dsc-agent install", "dsc-agent cert install", "dsc-agent lcm
# neutralise", "dsc-agent enroll", start the service. The script stops at the first
# failure: the node is then not enrolled and the service is not started.
# The certificate comes first: the agent creates it and puts it in LocalMachine\My, the
# LCM is told to decrypt credentials with it, and the enrolment gives it to the server.
#
# Upgrade: run it again with the new binary. The agent never replaces its own binary.
# VERIFY(V-037): twice on a node, and once with the LCM busy.
[CmdletBinding()]
param(
    [string]$ConfigTemplate = '',
    [string]$KeyFile = '',
    [string]$BinaryPath = '',
    [string]$ProgramDir = 'C:\Program Files\DscAgent',
    [string]$DataDir = 'C:\ProgramData\DscAgent'
)

$ErrorActionPreference = 'Stop'

# $ErrorActionPreference does not cover native programs: check each exit code.
function Invoke-Agent([string]$exe, [string[]]$arguments, [string]$consequence) {
    & $exe @arguments
    if ($LASTEXITCODE -ne 0) {
        throw "'dsc-agent $($arguments -join ' ')' failed with exit code $LASTEXITCODE. $consequence"
    }
}

# Write-RebootDifference warns when the LCM, before it is neutralised, treats reboots
# otherwise than the new configuration of the agent. Nothing is changed.
function Write-RebootDifference {
    $text = & $exe @($global + @('lcm', 'show')) | Out-String
    if ($LASTEXITCODE -ne 0) { Write-Warning 'The LCM settings could not be read to compare the reboot settings.'; return }
    $lcm = ConvertFrom-Json -InputObject $text
    if ($lcm.refresh_mode -eq 'Push' -and $lcm.configuration_mode -eq 'ApplyOnly' -and $lcm.action_after_reboot -eq 'StopConfiguration') {
        return # already neutral: these are not the settings of the administrator
    }
    $policy = (ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($config))).policy
    $reboot = $false; $action = 'ContinueConfiguration' # the defaults of the agent
    if ($null -ne $policy.reboot_if_needed) { $reboot = [bool]$policy.reboot_if_needed }
    if ($policy.action_after_reboot) { $action = [string]$policy.action_after_reboot }
    if ([bool]$lcm.reboot_node_if_needed -ne $reboot) {
        Write-Warning "The LCM has RebootNodeIfNeeded = $([bool]$lcm.reboot_node_if_needed); the agent will use reboot_if_needed = $reboot."
    }
    if ($lcm.action_after_reboot -and $lcm.action_after_reboot -ne $action) {
        Write-Warning "The LCM has ActionAfterReboot = $($lcm.action_after_reboot); the agent will use action_after_reboot = $action."
    }
}

# Install-Binary replaces the binary. Windows says that the service is stopped just
# before its process ends, and a program that reads the event log can keep the old
# binary open. A file in use cannot be overwritten but it can be renamed.
function Install-Binary {
    for ($i = 0; $i -lt 30; $i++) {
        if (-not (Get-Process -Name 'dsc-agent' -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $exe })) { break }
        Start-Sleep -Milliseconds 500
    }
    # Left by earlier upgrades: removed as soon as nothing uses them.
    Get-ChildItem -LiteralPath $ProgramDir -Filter 'dsc-agent.exe.old-*' -File | Remove-Item -Force -ErrorAction SilentlyContinue
    if (-not (Test-Path -LiteralPath $exe)) { Copy-Item -LiteralPath $BinaryPath -Destination $exe; return }
    $old = "$exe.old-$([DateTime]::UtcNow.Ticks)"
    Move-Item -LiteralPath $exe -Destination $old
    try {
        Copy-Item -LiteralPath $BinaryPath -Destination $exe
    } catch {
        Remove-Item -LiteralPath $exe -Force -ErrorAction SilentlyContinue
        Move-Item -LiteralPath $old -Destination $exe
        throw
    }
    Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
}

# --- 1. Checks: nothing is changed before all of them pass -------------------
if (-not [Environment]::Is64BitProcess) { throw 'Run this script in a 64-bit PowerShell. Nothing was changed.' }
if ($BinaryPath -eq '') { $BinaryPath = Join-Path $PSScriptRoot 'dsc-agent.exe' }
if (-not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) { throw "Binary not found: $BinaryPath. Nothing was changed." }
$BinaryPath = (Resolve-Path -LiteralPath $BinaryPath).ProviderPath
if ($KeyFile -ne '') {
    if (-not (Test-Path -LiteralPath $KeyFile -PathType Leaf)) { throw "Key file not found: $KeyFile. Nothing was changed." }
    $KeyFile = (Resolve-Path -LiteralPath $KeyFile).ProviderPath
}

$exe = Join-Path $ProgramDir 'dsc-agent.exe'
$config = Join-Path $DataDir 'config.json'
$writeConfig = -not (Test-Path -LiteralPath $config)
$toValidate = $config
if ($writeConfig) {
    if ($ConfigTemplate -eq '') { throw "This node has no $config`: -ConfigTemplate is mandatory. Nothing was changed." }
    if (-not (Test-Path -LiteralPath $ConfigTemplate -PathType Leaf)) { throw "Template not found: $ConfigTemplate. Nothing was changed." }
    $toValidate = (Resolve-Path -LiteralPath $ConfigTemplate).ProviderPath
} elseif ($ConfigTemplate -ne '') {
    Write-Host "Keeping the existing $config; the template is not used."
}
Invoke-Agent $BinaryPath @('config', 'validate', $toValidate) 'Nothing was changed.'

# --- 2. Service, binary, configuration ---------------------------------------
$service = Get-Service -Name 'DscAgent' -ErrorAction SilentlyContinue
if ($service -and $service.Status -ne 'Stopped') { Stop-Service -Name 'DscAgent' -Force }

if (-not (Test-Path -LiteralPath $ProgramDir)) { New-Item -ItemType Directory -Path $ProgramDir | Out-Null }
if ($BinaryPath -ne $exe) { Install-Binary }
if ($writeConfig) {
    if (-not (Test-Path -LiteralPath $DataDir)) { New-Item -ItemType Directory -Path $DataDir | Out-Null }
    # No byte-order mark: Set-Content -Encoding UTF8 of Windows PowerShell writes one.
    [IO.File]::WriteAllText($config, [IO.File]::ReadAllText($toValidate), (New-Object Text.UTF8Encoding($false)))
}

# --- 3 to 6. Agent -----------------------------------------------------------
$global = @()
if ($DataDir -ne 'C:\ProgramData\DscAgent') { $global = @('--config', $config) }
Invoke-Agent $exe ($global + @('install')) 'The node is not enrolled and the service is not started.'
# With a key the node registers again below, so an old certificate can be replaced.
$cert = @('cert', 'install')
if ($KeyFile -ne '' -or $env:DSC_AGENT_KEY) { $cert += '--renew' }
Invoke-Agent $exe ($global + $cert) 'The node is not enrolled and the service is not started.'
if ($writeConfig) { Write-RebootDifference }
Invoke-Agent $exe ($global + @('lcm', 'neutralise')) 'The node is not enrolled and the service is not started.'
if ($KeyFile -ne '') {
    Invoke-Agent $exe ($global + @('enroll', '--key-file', $KeyFile)) 'The service is not started.'
} elseif ($env:DSC_AGENT_KEY) {
    Invoke-Agent $exe ($global + @('enroll')) 'The service is not started.'
} else {
    Write-Host "No registration key given. To enrol this node, run: & '$exe' enroll --key-file <path>"
}
Start-Service -Name 'DscAgent'
Write-Host 'The DscAgent service is installed and started.'
exit 0
