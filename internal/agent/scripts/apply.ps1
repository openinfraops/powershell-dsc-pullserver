# apply.ps1 - apply a downloaded MOF with the LCM and report the result as JSON.
# Start-DscConfiguration -Path takes the DIRECTORY that holds <target>.mof.
# Arguments (allow-listed by psrun):
#   -RunDir <path>      absolute path of the directory that holds the MOF
#   -ModulePath <path>  accepted for compatibility, not used by the apply
#   -Force              always passed by the agent: an apply can be refused while
#                       the LCM holds a pending configuration
# stdout is one JSON object with the same keys on every path: Status (Success or
# Failure), RebootRequested, Errors (strings), StatusData ([] or one string),
# Warnings (strings; they do not change the Status).
# Exit code 0 for Success, 1 otherwise.
param(
    [Parameter(Mandatory=$true)]
    [string]$RunDir,
    [string]$ModulePath,
    [switch]$Force,
    [switch]$ShowVerbose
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

$warnings = @()
function Write-Result([bool]$ok, [bool]$reboot, [string[]]$errors, [string[]]$statusData) {
    $status = 'Failure'; $code = 1
    if ($ok) { $status = 'Success'; $code = 0 }
    $out = [ordered]@{
        Status          = $status
        RebootRequested = $reboot
        Errors          = @($errors | Where-Object { $_ })
        StatusData      = @($statusData | Where-Object { $_ })
        Warnings        = @($script:warnings | Where-Object { $_ })
    }
    Write-Output (ConvertTo-AsciiJson (ConvertTo-Json -Compress -Depth 5 -InputObject $out))
    exit $code
}

if (-not (Test-Path -LiteralPath $RunDir -PathType Container)) {
    Write-Result $false $false @('apply: run directory not found') @()
}
# Exactly one .mof, so that a stray file is never applied.
$mof = @(Get-ChildItem -LiteralPath $RunDir -Filter '*.mof' -File)
if ($mof.Count -ne 1) {
    Write-Result $false $false @("apply: $($mof.Count) .mof files in the run directory, want 1") @()
}

# Start-DscConfiguration -Path takes <computer>.mof: the session must name it.
$cim = New-LocalCimArgs $mof[0].BaseName

# DSC keeps StartDate to the second at best: compare with the whole second.
$started = (Get-Date).ToUniversalTime()
$started = $started.AddTicks(-($started.Ticks % [TimeSpan]::TicksPerSecond))

# The warning stream is written to stdout by "powershell -File" and would break
# the JSON: stream 3 is redirected on every DSC cmdlet. A preference variable is
# not inherited by module functions.
$errors = @()
$params = @{ Path = $RunDir; Wait = $true; Verbose = $false; ErrorAction = 'Stop' }
if ($Force) { $params.Force = $true }
try {
    if ($ShowVerbose) {
        # stdout carries the JSON: the verbose stream goes to stderr as it comes.
        $params.Verbose = $true
        Start-DscConfiguration @cim @params 3>$null 4>&1 | ForEach-Object {
            foreach ($line in ([string]$_ -split "`r?`n")) { [Console]::Error.WriteLine("VERBOSE: $line") }
        }
    } else {
        Start-DscConfiguration @cim @params 3>$null | Out-Null
    }
} catch {
    # Usual when a resource fails: the run status is still read and reported.
    $errors += [string]$_.Exception.Message
}

$run = $null
$history = ''
try {
    $run = @(Get-DscConfigurationStatus @cim -ErrorAction Stop 3>$null)[0]
} catch {
    $history = "Get-DscConfigurationStatus failed: $($_.Exception.Message)"
}
if ($history -and $errors.Count -eq 0) {
    # The DSC history of the node cannot be read (seen on nodes that come from the
    # LCM). The apply raised no error: the state of the LCM says whether it ended,
    # and the test below whether the node has what it asked for.
    $lcm = ''
    try {
        $lcm = [string](Get-DscLocalConfigurationManager @cim -ErrorAction Stop 3>$null).LCMState
    } catch {
        $history += " / Get-DscLocalConfigurationManager failed: $($_.Exception.Message)"
    }
    if ($lcm -eq 'Idle' -or $lcm -eq 'PendingReboot') {
        $script:warnings += $history
        $run = [pscustomobject]@{
            Status = 'Success'; StartDate = $started; Type = 'Initial'; Mode = 'Push'
            DurationInSeconds = [int]((Get-Date).ToUniversalTime() - $started).TotalSeconds
            RebootRequested = ($lcm -eq 'PendingReboot'); NumberOfResources = ''
            ResourcesInDesiredState = $null; ResourcesNotInDesiredState = $null
        }
    } else {
        $errors += "the LCM did not end the apply (state '$lcm')"
    }
}
if ($history -and $script:warnings.Count -eq 0) { $errors += $history }
if ($null -eq $run -or $null -eq $run.StartDate -or $run.StartDate.ToUniversalTime() -lt $started) {
    $errors += 'no run status for this apply'
    Write-Result $false $false $errors @()
}
$data = @(New-StatusEntry $run)
$ok = ($errors.Count -eq 0)
if ([string]$run.Status -ne 'Success') {
    $ok = $false
    $errors += "run status is '$($run.Status)'"
    if ($run.Error) { $errors += [string]$run.Error }
}

# A run that waits for a reboot is legitimately out of state: do not test it.
if ([bool]$run.RebootRequested) {
    Write-Result $ok $true $errors $data
}

try {
    $test = Test-DscConfiguration @cim -Detailed -ErrorAction Stop 3>$null
    if ($null -eq $test) { throw 'no result' }
    if (-not [bool]$test.InDesiredState) {
        $ok = $false
        $ids = @($test.ResourcesNotInDesiredState | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_.ResourceId })
        $errors += "not in the desired state after the apply: $($ids -join ', ')"
    }
    if ($history) {
        # No run to describe: the resources are those of the test.
        $run.ResourcesInDesiredState = $test.ResourcesInDesiredState
        $run.ResourcesNotInDesiredState = $test.ResourcesNotInDesiredState
        $run.NumberOfResources = @(@($test.ResourcesInDesiredState) + @($test.ResourcesNotInDesiredState) | Where-Object { $null -ne $_ }).Count
        if (-not $ok) { $run.Status = 'Failure' }
        $data = @(New-StatusEntry $run)
    }
} catch {
    $ok = $false
    $errors += "Test-DscConfiguration could not run: $($_.Exception.Message)"
}
Write-Result $ok $false $errors $data
