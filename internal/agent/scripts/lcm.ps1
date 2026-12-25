# lcm.ps1 - report the LCM status as JSON on stdout.
# Invoked by the dsc-agent as: powershell -NoProfile -ExecutionPolicy Bypass -File lcm.ps1 <action>
# Action is one of: get (default). Only JSON is written to stdout; all diagnostics
# go to stderr so the agent can parse stdout strictly.
param(
    [ValidateSet('get','test','apply')]
    [string]$Action = 'get'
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

# >>> shared: ascii-json
function ConvertTo-AsciiJson([string]$json) {
    # Windows PowerShell writes a redirected stdout in the console code page, not in
    # UTF-8. Pure ASCII is the same in both. It also covers the JSON string that is
    # inside StatusData.
    return [regex]::Replace($json, '[^\x00-\x7F]', { param($m) '\u{0:x4}' -f [int][char]$m.Value })
}
# <<< shared: ascii-json

function Get-LcmStatus {
    $mode = 'ApplyAndMonitor'
    try {
        $lcm = Get-DscLocalConfigurationManager @cim -ErrorAction Stop
        if ($null -ne $lcm -and $lcm.ConfigurationMode) {
            $mode = [string]$lcm.ConfigurationMode
        }
    } catch {
        # The agent may run before LCM is configured; report the default and note
        # the diagnostic on stderr.
        [Console]::Error.WriteLine("lcm: Get-DscLocalConfigurationManager failed: $($_.Exception.Message)")
    }
    $out = [ordered]@{
        ConfigurationMode = $mode
        RefreshMode       = 'Pull'
        Status            = 'OK'
    }
    Write-Output (ConvertTo-AsciiJson (ConvertTo-Json -Compress -InputObject $out))
}

switch ($Action) {
    'get'   { Get-LcmStatus }
    'test'  { Get-LcmStatus }
    'apply' { Get-LcmStatus }
}
