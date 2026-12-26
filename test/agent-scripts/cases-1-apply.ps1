# Cases for apply.ps1, report.ps1 and test-state.ps1.

function New-RunDir {
    $d = New-Dir 'rundir'
    [IO.File]::WriteAllText((Join-Path $d 'node.mof'), '// mof')
    return $d
}

function Invoke-Apply([hashtable]$environment) {
    if (-not $environment.ContainsKey('DSC_STUB_DIR')) { $environment.DSC_STUB_DIR = New-Dir 'stub' }
    return Invoke-AgentScript 'apply' @('-RunDir', (New-RunDir), '-Force') $environment
}

# Every apply result has the same keys and types; a failure exits with 1.
function Get-ApplyJson($r, [string]$status, [int]$entries) {
    $j = Get-Json $r
    $keys = @($j.PSObject.Properties | ForEach-Object { $_.Name }) -join ','
    Assert ($keys -eq 'Status,RebootRequested,Errors,StatusData,Warnings') "keys: $keys"
    Assert ($j.Status -eq $status) "Status = $($j.Status), errors: $($j.Errors -join ' / ')"
    Assert ($j.RebootRequested -is [bool]) 'RebootRequested is not a Boolean'
    Assert ($r.Stdout -match '"Errors":\[') 'Errors is not an array'
    Assert ($r.Stdout -match '"StatusData":\[') 'StatusData is not an array'
    Assert (@($j.StatusData).Count -eq $entries) "StatusData has $(@($j.StatusData).Count) entries, want $entries"
    $want = 1; if ($status -eq 'Success') { $want = 0 }
    Assert ($r.ExitCode -eq $want) "exit code $($r.ExitCode), want $want"
    return $j
}

function Get-Entry($j) {
    $first = @($j.StatusData)[0]
    Assert ($first -is [string]) 'a StatusData element is not a string'
    $e = ConvertFrom-Json -InputObject $first
    Assert ($null -ne $e.PSObject.Properties['MetaData']) 'the entry has no MetaData'
    Assert ($first -match '"ResourcesInDesiredState":\[' -and $first -match '"ResourcesNotInDesiredState":\[') 'a resource list is not an array'
    return $e
}

Test-Case 'apply: compliant' {
    $stub = New-Dir 'stub'
    $j = Get-ApplyJson (Invoke-Apply @{ DSC_STUB_DIR = $stub }) 'Success' 1
    Assert (@($j.Errors).Count -eq 0) 'unexpected errors'
    $e = Get-Entry $j
    Assert ($e.MetaData -like '*Name: App*') 'MetaData is not the one of the run'
    Assert (@($e.ResourcesInDesiredState).Count -eq 2) 'want two resources in state'
    Assert ([IO.File]::ReadAllText((Join-Path $stub 'calls.txt')) -match 'Wait=True Force=True') 'Start-DscConfiguration was not called with -Wait -Force'
}
Test-Case 'apply: resource failed, error raised' {
    $j = Get-ApplyJson (Invoke-Apply @{ DSC_STUB_START = 'throw'; DSC_STUB_RUN = 'failure'; DSC_STUB_TEST = 'drift' }) 'Failure' 1
    Assert (($j.Errors -join ' ') -like '*resource failed*') 'the error is missing'
    Assert (@((Get-Entry $j).ResourcesNotInDesiredState).Count -eq 1) 'want one resource out of state'
}
Test-Case 'apply: resource failed, no error raised' {
    $j = Get-ApplyJson (Invoke-Apply @{ DSC_STUB_RUN = 'failure'; DSC_STUB_TEST = 'drift' }) 'Failure' 1
    Assert (($j.Errors -join ' ') -like '*resource failed*') 'the run error is missing'
}
Test-Case 'apply: error raised but the run succeeded' {
    $null = Get-ApplyJson (Invoke-Apply @{ DSC_STUB_START = 'throw' }) 'Failure' 1
}
Test-Case 'apply: not compliant afterwards' {
    $j = Get-ApplyJson (Invoke-Apply @{ DSC_STUB_TEST = 'drift' }) 'Failure' 1
    Assert (($j.Errors -join ' ').Contains('[File]B')) "the error does not name the resource: $($j.Errors)"
}
Test-Case 'apply: reboot requested' {
    $stub = New-Dir 'stub'
    $j = Get-ApplyJson (Invoke-Apply @{ DSC_STUB_DIR = $stub; DSC_STUB_RUN = 'reboot'; DSC_STUB_TEST = 'drift' }) 'Success' 1
    Assert $j.RebootRequested 'RebootRequested is false'
    Assert ([IO.File]::ReadAllText((Join-Path $stub 'calls.txt')) -notmatch 'Test-DscConfiguration') 'the test ran while a reboot is requested'
}
Test-Case 'apply: stale status' {
    $j = Get-ApplyJson (Invoke-Apply @{ DSC_STUB_RUN = 'stale' }) 'Failure' 0
    Assert ($j.Errors -contains 'no run status for this apply') "errors: $($j.Errors)"
}
Test-Case 'apply: no status' {
    $j = Get-ApplyJson (Invoke-Apply @{ DSC_STUB_RUN = 'none' }) 'Failure' 0
    Assert ($j.Errors -contains 'no run status for this apply') "errors: $($j.Errors)"
}
Test-Case 'apply: status unreadable, node compliant' {
    $j = Get-ApplyJson (Invoke-Apply @{ DSC_STUB_RUN = 'throw'; DSC_STUB_LCM = 'neutral' }) 'Success' 1
    Assert (@($j.Errors).Count -eq 0) "errors: $($j.Errors)"
    Assert (($j.Warnings -join ' ') -like '*cannot be read*') "warnings: $($j.Warnings)"
    $e = Get-Entry $j
    Assert ($e.Status -eq 'Success' -and $e.NumberOfResources -eq '2') "entry: $($e.Status) $($e.NumberOfResources)"
    Assert (@($e.ResourcesInDesiredState).Count -eq 2) 'want the two resources of the test'
}
Test-Case 'apply: status unreadable, node not compliant' {
    $j = Get-ApplyJson (Invoke-Apply @{ DSC_STUB_RUN = 'throw'; DSC_STUB_LCM = 'neutral'; DSC_STUB_TEST = 'drift' }) 'Failure' 1
    Assert (($j.Errors -join ' ').Contains('[File]B')) "errors: $($j.Errors)"
    Assert ((Get-Entry $j).Status -eq 'Failure') 'the entry must be a failure'
}
Test-Case 'apply: status unreadable, reboot requested' {
    $j = Get-ApplyJson (Invoke-Apply @{ DSC_STUB_RUN = 'throw'; DSC_STUB_LCM = 'reboot'; DSC_STUB_TEST = 'drift' }) 'Success' 1
    Assert $j.RebootRequested 'RebootRequested is false'
}
Test-Case 'apply: status unreadable, apply not ended' {
    $j = Get-ApplyJson (Invoke-Apply @{ DSC_STUB_RUN = 'throw'; DSC_STUB_LCM = 'pendingconfig' }) 'Failure' 0
    Assert (($j.Errors -join ' ') -like '*did not end*cannot be read*') "errors: $($j.Errors)"
}
Test-Case 'apply: status and LCM unreadable' {
    $null = Get-ApplyJson (Invoke-Apply @{ DSC_STUB_RUN = 'throw'; DSC_STUB_LCM = 'throw' }) 'Failure' 0
}
Test-Case 'apply: status unreadable, error raised' {
    $j = Get-ApplyJson (Invoke-Apply @{ DSC_STUB_RUN = 'throw'; DSC_STUB_LCM = 'neutral'; DSC_STUB_START = 'throw' }) 'Failure' 0
    Assert (($j.Errors -join ' ') -like '*resource failed*') "errors: $($j.Errors)"
}
Test-Case 'apply: status unreadable, test in error' {
    $null = Get-ApplyJson (Invoke-Apply @{ DSC_STUB_RUN = 'throw'; DSC_STUB_LCM = 'neutral'; DSC_STUB_TEST = 'throw' }) 'Failure' 1
}
Test-Case 'apply: test in error' {
    $j = Get-ApplyJson (Invoke-Apply @{ DSC_STUB_TEST = 'throw' }) 'Failure' 1
    Assert (($j.Errors -join ' ') -like '*could not run*') "errors: $($j.Errors)"
}
Test-Case 'apply: no MOF' {
    $r = Invoke-AgentScript 'apply' @('-RunDir', (New-Dir 'empty'), '-Force') @{}
    $null = Get-ApplyJson $r 'Failure' 0
}

Test-Case 'report: normal' {
    $r = Invoke-AgentScript 'report' @('-Json') @{}
    $j = Get-Json $r
    Assert ($r.ExitCode -eq 0 -and $j.Status -eq 'Success') "exit $($r.ExitCode), Status $($j.Status)"
    $e = Get-Entry $j
    Assert ($e.JobID -eq $j.JobId -and $e.DurationInSeconds -eq '3' -and $e.Type -eq 'Initial') 'wrong entry'
    # ConvertFrom-Json turns dates into DateTime in PowerShell 7: read the text.
    Assert (@($j.StatusData)[0] -match '"StartDate":"[0-9T:.-]+Z"') 'StartDate is not a UTC date'
}
Test-Case 'report: empty history' {
    $r = Invoke-AgentScript 'report' @('-Json') @{ DSC_STUB_RUN = 'none' }
    $j = Get-Json $r
    Assert ($r.ExitCode -eq 0 -and $j.Status -eq '') "exit $($r.ExitCode), Status $($j.Status)"
    Assert ($r.Stdout -match '"StatusData":\[\]') "StatusData: $($r.Stdout)"
}
Test-Case 'report: unreadable' {
    $r = Invoke-AgentScript 'report' @('-Json') @{ DSC_STUB_RUN = 'throw' }
    Assert ($r.ExitCode -eq 1 -and $r.Stdout -eq '') "exit $($r.ExitCode), stdout $($r.Stdout)"
    Assert ($r.Stderr -like '*cannot be read*') "stderr: $($r.Stderr)"
}

Test-Case 'test-state: compliant' {
    $r = Invoke-AgentScript 'test-state' @('-Json') @{}
    $j = Get-Json $r
    Assert ($r.ExitCode -eq 0 -and $j.InDesiredState -eq $true) 'want in state'
    Assert (@($j.ResourcesInDesiredState).Count -eq 2) 'want two resources in state'
    Assert ($r.Stdout -match '"ResourcesNotInDesiredState":\[\]') 'want an empty array'
}
Test-Case 'test-state: drift' {
    $r = Invoke-AgentScript 'test-state' @('-Json') @{ DSC_STUB_TEST = 'drift' }
    $j = Get-Json $r
    Assert ($r.ExitCode -eq 0 -and $j.InDesiredState -eq $false) 'want out of state'
    Assert ($r.Stdout -match '"ResourcesNotInDesiredState":\[\{') 'one resource must still be an array'
    Assert (@($j.ResourcesNotInDesiredState)[0].ResourceId -eq '[File]B') 'wrong resource'
}
Test-Case 'test-state: error' {
    $r = Invoke-AgentScript 'test-state' @('-Json') @{ DSC_STUB_TEST = 'throw' }
    Assert ($r.ExitCode -eq 1 -and $r.Stdout -eq '') "exit $($r.ExitCode), stdout $($r.Stdout)"
}

Test-Case 'apply: accented error is pure ASCII on stdout' {
    $r = Invoke-Apply @{ DSC_STUB_START = 'throw'; DSC_STUB_RUN = 'failure'; DSC_STUB_TEST = 'drift'; DSC_STUB_ERROR = 'accent' }
    foreach ($b in $r.Bytes) { Assert ($b -le 0x7F) "byte $b on stdout" }
    $j = Get-ApplyJson $r 'Failure' 1
    $want = 'acc' + [char]0xE8 + 's refus' + [char]0xE9 + ' "C:\temp" ' + [char]0x20AC
    Assert ($j.Errors -contains $want) "Errors: $($j.Errors -join ' / ')"
    Assert ((Get-Entry $j).Error -eq $want) "entry error: $((Get-Entry $j).Error)"
}
