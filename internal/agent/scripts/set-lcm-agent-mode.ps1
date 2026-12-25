# set-lcm-agent-mode.ps1 - neutralise the LCM so that dsc-agent is the only actor.
# Run only by "dsc-agent lcm neutralise" (the deployment), never by the service.
# The neutral settings are constants of this script: Push, ApplyOnly, no reboot,
# no resume after a reboot, and no download, module or report manager.
# Arguments (allow-listed by psrun):
#   -WorkDir <path>        protected directory of the agent; the meta-configuration
#                          is compiled in a new sub-directory, always removed
#   -CertificateID <hex>   certificate the LCM already uses, kept unchanged
# Output: {"Status":"OK"} and exit code 0. On error nothing on stdout, the message
# on stderr and exit code 1.
# VERIFY(V-020, V-031, V-044): on a real node.
param(
    [Parameter(Mandatory=$true)]
    [string]$WorkDir,
    [string]$CertificateID
)
$ErrorActionPreference = 'Stop'

# >>> shared: cim-session
# A DSC cmdlet goes through WinRM even on the local machine, and WinRM can follow
# the system proxy (HTTP 502). The session asks for no proxy. An empty table keeps
# the default behaviour when the session cannot be opened.
function New-LocalCimArgs([string]$computer) {
    try {
        $option = New-CimSessionOption -ProxyType None
        return @{ CimSession = (New-CimSession -ComputerName $computer -SessionOption $option -ErrorAction Stop 3>$null) }
    } catch {
        [Console]::Error.WriteLine("cim-session: not opened, default used: $($_.Exception.Message)")
        return @{}
    }
}
# <<< shared: cim-session
$cim = New-LocalCimArgs 'localhost'

[DscLocalConfigurationManager()]
Configuration DscAgentNeutralLcm {
    param([string]$Certificate)
    Node 'localhost' {
        if ($Certificate) {
            Settings { RefreshMode = 'Push'; ConfigurationMode = 'ApplyOnly'; RebootNodeIfNeeded = $false; ActionAfterReboot = 'StopConfiguration'; CertificateID = $Certificate }
        } else {
            Settings { RefreshMode = 'Push'; ConfigurationMode = 'ApplyOnly'; RebootNodeIfNeeded = $false; ActionAfterReboot = 'StopConfiguration' }
        }
    }
}

$failure = ''
$out = Join-Path $WorkDir ('lcm-' + [guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Path $out | Out-Null
    # Streams 1 and 3 are dropped: the compilation prints a file object, and
    # warnings would reach stdout.
    DscAgentNeutralLcm -Certificate $CertificateID -OutputPath $out 3>$null | Out-Null
    Set-DscLocalConfigurationManager @cim -Path $out -Force -ErrorAction Stop 3>$null | Out-Null
} catch {
    $failure = [string]$_.Exception.Message
} finally {
    Remove-Item -LiteralPath $out -Recurse -Force -ErrorAction SilentlyContinue
}
if ($failure) {
    [Console]::Error.WriteLine("set-lcm-agent-mode: $failure")
    exit 1
}
Write-Output '{"Status":"OK"}'
exit 0
