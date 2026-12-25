# get-lcm-settings.ps1 - report the LCM settings as one JSON object on stdout.
# When the LCM cannot be read, or gives no RefreshMode or ConfigurationMode, there
# is no JSON and the exit code is 1: a default is never invented.
# The managers are read from the real properties ConfigurationDownloadManagers,
# ResourceModuleManagers and ReportManagers; ConfigurationRepositoryWeb and
# ReportServerWeb are names of configuration blocks, not properties. What the
# agent cannot put back is listed in NotRestorable.
# VERIFY(V-021, V-045): the property names on Windows Server 2016 to 2025.
param()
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

try {
    # Stream 3 (warnings) would reach stdout and break the JSON.
    $lcm = Get-DscLocalConfigurationManager @cim -ErrorAction Stop 3>$null
    if ($null -eq $lcm) { throw 'no settings returned' }
    if (-not $lcm.RefreshMode -or -not $lcm.ConfigurationMode) { throw 'RefreshMode or ConfigurationMode is empty' }
} catch {
    [Console]::Error.WriteLine("get-lcm-settings: $($_.Exception.Message)")
    exit 1
}

$script:lost = @()
# The instance name of "[ConfigurationRepositoryWeb]PullServer" is "PullServer".
function Get-WebManager($list, [string]$label) {
    foreach ($m in @($list)) {
        if ($null -eq $m) { continue }
        $id = [string]$m.ResourceId
        $url = [string]$m.ServerURL
        if (-not $url) { $script:lost += "$label $id"; continue }
        [ordered]@{
            Name = ($id -replace '^\[[^\]]*\]', ''); ServerURL = $url
            ConfigurationNames = [string[]]@($m.ConfigurationNames | Where-Object { $_ })
            CertificateID = [string]$m.CertificateID
            AllowUnsecureConnection = [bool]$m.AllowUnsecureConnection
        }
    }
}
$download = @(Get-WebManager $lcm.ConfigurationDownloadManagers 'download manager')
$modules = @(Get-WebManager $lcm.ResourceModuleManagers 'module manager')
$reports = @(Get-WebManager $lcm.ReportManagers 'report manager')
foreach ($p in @($lcm.PartialConfigurations)) {
    if ($null -ne $p) { $script:lost += "partial configuration $($p.ResourceId)" }
}
if ($lcm.DownloadManagerName) { $script:lost += "legacy download manager $($lcm.DownloadManagerName)" }

$out = [ordered]@{
    AgentId                    = [string]$lcm.AgentId
    NodeName                   = [string]$env:COMPUTERNAME
    LCMVersion                 = [string]$lcm.LCMVersion
    LCMState                   = [string]$lcm.LCMState
    LCMStateDetail             = [string]$lcm.LCMStateDetail
    CertificateID              = [string]$lcm.CertificateID
    ConfigurationID            = [string]$lcm.ConfigurationID
    ConfigurationMode          = [string]$lcm.ConfigurationMode
    RefreshMode                = [string]$lcm.RefreshMode
    RefreshIntervalMinutes     = [int]$lcm.RefreshFrequencyMins
    ConsistencyIntervalMinutes = [int]$lcm.ConfigurationModeFrequencyMins
    RebootNodeIfNeeded         = [bool]$lcm.RebootNodeIfNeeded
    ActionAfterReboot          = [string]$lcm.ActionAfterReboot
    AllowModuleOverwrite       = [bool]$lcm.AllowModuleOverwrite
    StatusRetentionTimeInDays  = [int]$lcm.StatusRetentionTimeInDays
    DownloadManagers           = $download
    ModuleManagers             = $modules
    ReportManagers             = $reports
    NotRestorable              = [string[]]@($script:lost)
}
Write-Output (ConvertTo-AsciiJson (ConvertTo-Json -Compress -Depth 5 -InputObject $out))
exit 0
