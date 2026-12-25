# report.ps1 - report the last DSC run as one JSON object on stdout.
# Keys: JobId, Status, RebootRequested, Errors, StatusData ([] or one string).
# An empty history is not an error: Status is empty and StatusData is []. When
# the status cannot be read there is no JSON and the exit code is 1.
param(
    [switch]$Json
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

# >>> shared: resource-list
function ConvertTo-ResourceList($items, [bool]$inState) {
    # Callers wrap the call in @() so that zero or one resource is still a JSON
    # array. "return ,$out" is avoided: Windows PowerShell 5.1 can print such an
    # array as {"value":[...],"Count":n}.
    # Same fields and same "True"/"False" strings as the LCM sends.
    foreach ($r in @($items)) {
        if ($null -eq $r) { continue }
        $state = $inState
        if ($null -ne $r.InDesiredState) { $state = [bool]$r.InDesiredState }
        $startDate = [string]$r.StartDate
        if ($r.StartDate -is [datetime]) { $startDate = $r.StartDate.ToUniversalTime().ToString('o') }
        $item = [ordered]@{
            SourceInfo = [string]$r.SourceInfo; ModuleName = [string]$r.ModuleName
            ModuleVersion = [string]$r.ModuleVersion
            DurationInSeconds = [string]$r.DurationInSeconds
            InstanceName = [string]$r.InstanceName; StartDate = $startDate
            ResourceName = [string]$r.ResourceName
            StateChanged = [string][bool]$r.StateChanged
            RebootRequested = [string][bool]$r.RebootRequested
            ResourceId = [string]$r.ResourceId
            ConfigurationName = [string]$r.ConfigurationName
            InDesiredState = [string]$state
        }
        # A resource in the desired state has no error column, as with the LCM.
        if (-not $state -or $r.Error) { $item.Error = [string]$r.Error }
        $item
    }
}
# <<< shared: resource-list

# >>> shared: status-entry
function New-StatusEntry($run) {
    # One JSON *string*: the server unmarshals each StatusData element from a string.
    $start = ''; $end = ''
    if ($null -ne $run.StartDate) {
        $start = $run.StartDate.ToUniversalTime().ToString('o')
        $end = $run.StartDate.AddSeconds([double]$run.DurationInSeconds).ToUniversalTime().ToString('o')
    }
    $entry = [ordered]@{
        MetaData = [string]$run.MetaData; JobID = [string]$run.JobID
        Status = [string]$run.Status; Type = [string]$run.Type; Mode = [string]$run.Mode
        StartDate = $start; EndDate = $end
        DurationInSeconds = [string]$run.DurationInSeconds
        NumberOfResources = [string]$run.NumberOfResources
        RebootRequested = [string][bool]$run.RebootRequested
        Error = [string]$run.Error
        ResourcesInDesiredState = @(ConvertTo-ResourceList $run.ResourcesInDesiredState $true)
        ResourcesNotInDesiredState = @(ConvertTo-ResourceList $run.ResourcesNotInDesiredState $false)
    }
    return (ConvertTo-Json -Compress -Depth 5 -InputObject $entry)
}
# <<< shared: status-entry

try {
    # Stream 3 (warnings) would reach stdout and break the JSON.
    $run = @(Get-DscConfigurationStatus @cim -ErrorAction Stop 3>$null)[0]
} catch {
    [Console]::Error.WriteLine("report: Get-DscConfigurationStatus failed: $($_.Exception.Message)")
    exit 1
}

$out = [ordered]@{ JobId = ''; Status = ''; RebootRequested = $false; Errors = @(); StatusData = @() }
if ($null -ne $run) {
    $out.JobId = [string]$run.JobID
    $out.Status = [string]$run.Status
    $out.RebootRequested = [bool]$run.RebootRequested
    if ($run.Error) { $out.Errors = @([string]$run.Error) }
    $out.StatusData = [string[]]@(New-StatusEntry $run)
}
Write-Output (ConvertTo-AsciiJson (ConvertTo-Json -Compress -Depth 5 -InputObject $out))
exit 0
