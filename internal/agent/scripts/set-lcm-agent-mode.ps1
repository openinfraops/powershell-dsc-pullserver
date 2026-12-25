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
    Set-DscLocalConfigurationManager -Path $out -Force -ErrorAction Stop 3>$null | Out-Null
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
