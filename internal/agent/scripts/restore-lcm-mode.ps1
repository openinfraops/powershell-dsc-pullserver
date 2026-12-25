# restore-lcm-mode.ps1 - put back the LCM settings captured before neutralising.
# Run by "dsc-agent lcm restore" and "dsc-agent uninstall"; works offline.
# Arguments (allow-listed by psrun):
#   -WorkDir <path>        protected directory of the agent; the meta-configuration
#                          is compiled in a new sub-directory, always removed
#   -SettingsFile <path>   JSON written by the agent in its protected directory.
#                          Its values are only used as data, never as script text.
# Output: {"Status":"OK"} and exit code 0. On error nothing on stdout, the message
# on stderr and exit code 1.
# The registration key cannot be read back, so it cannot be restored.
# VERIFY(V-032, V-046): on a real node.
param(
    [Parameter(Mandatory=$true)]
    [string]$WorkDir,
    [Parameter(Mandatory=$true)]
    [string]$SettingsFile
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
Configuration DscAgentRestoreLcm {
    param($Lcm)
    Node 'localhost' {
        Settings {
            RefreshMode                    = $Lcm.RefreshMode
            ConfigurationMode              = $Lcm.ConfigurationMode
            RefreshFrequencyMins           = $Lcm.RefreshFrequencyMins
            ConfigurationModeFrequencyMins = $Lcm.ConfigurationModeFrequencyMins
            StatusRetentionTimeInDays      = $Lcm.StatusRetentionTimeInDays
            RebootNodeIfNeeded             = $Lcm.RebootNodeIfNeeded
            ActionAfterReboot              = $Lcm.ActionAfterReboot
            AllowModuleOverwrite           = $Lcm.AllowModuleOverwrite
            CertificateID                  = $Lcm.CertificateID
            ConfigurationID                = $Lcm.ConfigurationID
        }
        foreach ($m in $Lcm.DownloadManagers) {
            ConfigurationRepositoryWeb $m.Name {
                ServerURL               = $m.ServerURL
                ConfigurationNames      = $m.ConfigurationNames
                CertificateID           = $m.CertificateID
                AllowUnsecureConnection = $m.AllowUnsecureConnection
            }
        }
        foreach ($m in $Lcm.ModuleManagers) {
            ResourceRepositoryWeb $m.Name {
                ServerURL               = $m.ServerURL
                CertificateID           = $m.CertificateID
                AllowUnsecureConnection = $m.AllowUnsecureConnection
            }
        }
        foreach ($m in $Lcm.ReportManagers) {
            ReportServerWeb $m.Name {
                ServerURL               = $m.ServerURL
                CertificateID           = $m.CertificateID
                AllowUnsecureConnection = $m.AllowUnsecureConnection
            }
        }
    }
}

# An absent string must stay $null: it is compiled as NULL, which means not set.
function Get-Text($v) { if ([string]::IsNullOrEmpty([string]$v)) { return $null } return [string]$v }
# An absent number would be read as 0 and refused: use the LCM default.
function Get-Number($v, [uint32]$default) { if ([int64]$v -le 0) { return $default } return [uint32]$v }
function Get-Manager($list) {
    foreach ($m in @($list)) {
        if ($null -eq $m) { continue }
        $names = $null
        if (@($m.ConfigurationNames | Where-Object { $_ }).Count -gt 0) { $names = [string[]]@($m.ConfigurationNames) }
        [pscustomobject]@{
            Name = [string]$m.Name; ServerURL = [string]$m.ServerURL; ConfigurationNames = $names
            CertificateID = (Get-Text $m.CertificateID); AllowUnsecureConnection = [bool]$m.AllowUnsecureConnection
        }
    }
}

$failure = ''
$out = Join-Path $WorkDir ('lcm-' + [guid]::NewGuid().ToString('N'))
try {
    $s = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($SettingsFile))
    if (-not $s.RefreshMode -or -not $s.ConfigurationMode) { throw 'the settings file has no RefreshMode or ConfigurationMode' }
    $action = Get-Text $s.ActionAfterReboot
    if (-not $action) { $action = 'ContinueConfiguration' }
    $lcm = [pscustomobject]@{
        RefreshMode = [string]$s.RefreshMode; ConfigurationMode = [string]$s.ConfigurationMode
        RefreshFrequencyMins = (Get-Number $s.RefreshIntervalMinutes 30)
        ConfigurationModeFrequencyMins = (Get-Number $s.ConsistencyIntervalMinutes 15)
        StatusRetentionTimeInDays = (Get-Number $s.StatusRetentionTimeInDays 10)
        RebootNodeIfNeeded = [bool]$s.RebootNodeIfNeeded; ActionAfterReboot = $action
        AllowModuleOverwrite = [bool]$s.AllowModuleOverwrite
        CertificateID = (Get-Text $s.CertificateID); ConfigurationID = (Get-Text $s.ConfigurationID)
        DownloadManagers = @(Get-Manager $s.DownloadManagers)
        ModuleManagers = @(Get-Manager $s.ModuleManagers)
        ReportManagers = @(Get-Manager $s.ReportManagers)
    }
    New-Item -ItemType Directory -Path $out | Out-Null
    DscAgentRestoreLcm -Lcm $lcm -OutputPath $out 3>$null | Out-Null
    Set-DscLocalConfigurationManager @cim -Path $out -Force -ErrorAction Stop 3>$null | Out-Null
} catch {
    $failure = [string]$_.Exception.Message
} finally {
    Remove-Item -LiteralPath $out -Recurse -Force -ErrorAction SilentlyContinue
}
if ($failure) {
    [Console]::Error.WriteLine("restore-lcm-mode: $failure")
    exit 1
}
Write-Output '{"Status":"OK"}'
exit 0
