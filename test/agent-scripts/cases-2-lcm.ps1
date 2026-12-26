# Cases for get-lcm-settings.ps1, set-lcm-agent-mode.ps1 and restore-lcm-mode.ps1.

Test-Case 'get-lcm-settings: pull server' {
    $r = Invoke-AgentScript 'get-lcm-settings' @() @{}
    $j = Get-Json $r
    Assert ($r.ExitCode -eq 0) "exit $($r.ExitCode)"
    Assert ($j.RefreshIntervalMinutes -eq 40 -and $j.ConsistencyIntervalMinutes -eq 20 -and $j.StatusRetentionTimeInDays -eq 12) 'wrong frequencies'
    Assert ($j.ActionAfterReboot -eq 'ContinueConfiguration' -and $j.AllowModuleOverwrite -eq $true -and $j.RebootNodeIfNeeded -eq $true) 'wrong settings'
    foreach ($k in 'DownloadManagers', 'ModuleManagers', 'ReportManagers') {
        Assert ($r.Stdout -match ('"' + $k + '":\[\{')) "$k is not an array with one manager"
        Assert (@($j.$k)[0].ServerURL -eq 'https://pull.example.com/PSDSCPullServer.svc') "$k has a wrong URL"
    }
    Assert ($j.LCMState -eq 'Idle' -and $r.Stdout -match '"LCMStateDetail":"') 'no LCMState or LCMStateDetail'
    Assert (@($j.DownloadManagers)[0].Name -eq 'PullServer') 'wrong instance name'
    Assert ($r.Stdout -match '"ConfigurationNames":\["App"\]') 'ConfigurationNames is not an array'
    Assert ($r.Stdout -match '"NotRestorable":\[\]') 'NotRestorable must be empty'
}
Test-Case 'get-lcm-settings: file share with partial configurations' {
    $r = Invoke-AgentScript 'get-lcm-settings' @() @{ DSC_STUB_LCM = 'share' }
    $j = Get-Json $r
    Assert ($r.Stdout -match '"DownloadManagers":\[\]') 'a file share is not a web manager'
    Assert (@($j.NotRestorable).Count -eq 3) "NotRestorable: $($j.NotRestorable -join ', ')"
}
foreach ($kind in 'throw', 'incomplete') {
    Test-Case "get-lcm-settings: unreadable ($kind)" {
        $r = Invoke-AgentScript 'get-lcm-settings' @() @{ DSC_STUB_LCM = $kind }
        Assert ($r.ExitCode -eq 1 -and $r.Stdout -eq '') "exit $($r.ExitCode), stdout $($r.Stdout)"
        Assert ($r.Stderr -ne '') 'no message on stderr'
    }
}

# Invoke-LcmScript runs a script that compiles, and returns the MOF it applied.
function Invoke-LcmScript([string]$name, [string[]]$more, [hashtable]$environment) {
    $work = New-Dir 'work'; $stub = New-Dir 'stub'
    $environment.DSC_STUB_DIR = $stub
    $r = Invoke-AgentScript $name (@('-WorkDir', $work) + $more) $environment
    Assert (@(Get-ChildItem -LiteralPath $work -Force).Count -eq 0) 'the working directory is not cleaned'
    $file = Join-Path $stub 'applied.meta.mof'; $mof = ''
    if (Test-Path -LiteralPath $file) { $mof = [IO.File]::ReadAllText($file) }
    $r | Add-Member -NotePropertyName Mof -NotePropertyValue $mof
    return $r
}
function Assert-Ok($r) {
    Assert ($r.ExitCode -eq 0) "exit $($r.ExitCode): $($r.Stderr)"
    Assert ($r.Stdout -eq '{"Status":"OK"}') "stdout: $($r.Stdout)"
}
function Assert-Mof($r, [string]$pattern) { Assert ($r.Mof -match $pattern) "the MOF does not match $pattern : $($r.Mof)" }
function New-SettingsFile([string]$json) {
    $f = Join-Path (New-Dir 'settings') 'previous.json'
    [IO.File]::WriteAllText($f, $json)
    return $f
}

$compiled = @{}
$compiled['set-lcm-agent-mode: with a certificate'] = {
    $r = Invoke-LcmScript 'set-lcm-agent-mode' @('-CertificateID', 'ABCDEF0123456789ABCDEF0123456789ABCDEF01') @{}
    Assert-Ok $r
    Assert-Mof $r 'RefreshMode\s*=\s*"Push"'
    Assert-Mof $r 'ConfigurationMode\s*=\s*"ApplyOnly"'
    Assert-Mof $r '(?i)RebootNodeIfNeeded\s*=\s*False'
    Assert-Mof $r 'ActionAfterReboot\s*=\s*"StopConfiguration"'
    Assert-Mof $r 'CertificateID\s*=\s*"ABCDEF0123456789ABCDEF0123456789ABCDEF01"'
    Assert ($r.Mof -notmatch 'ServerURL|WebDownloadManager|WebReportManager|WebResourceManager') 'the neutral MOF has a manager'
}
$compiled['set-lcm-agent-mode: without a certificate'] = {
    $r = Invoke-LcmScript 'set-lcm-agent-mode' @() @{}
    Assert-Ok $r
    Assert ($r.Mof -notmatch 'CertificateID') 'an empty certificate was compiled'
}
$compiled['set-lcm-agent-mode: refused by the LCM'] = {
    $r = Invoke-LcmScript 'set-lcm-agent-mode' @() @{ DSC_STUB_LCM = 'refuse' }
    Assert ($r.ExitCode -eq 1 -and $r.Stdout -eq '') "exit $($r.ExitCode), stdout $($r.Stdout)"
    Assert ($r.Stderr -like '*refused*') "stderr: $($r.Stderr)"
}
$compiled['restore-lcm-mode: pull server'] = {
    $f = New-SettingsFile '{"RefreshMode":"Pull","ConfigurationMode":"ApplyAndAutoCorrect","RefreshIntervalMinutes":45,"ConsistencyIntervalMinutes":25,"StatusRetentionTimeInDays":7,"RebootNodeIfNeeded":true,"ActionAfterReboot":"StopConfiguration","AllowModuleOverwrite":true,"CertificateID":"","ConfigurationID":"","DownloadManagers":[{"Name":"Pull$(1+1)","ServerURL":"https://pull.example.com/$env:TEMP/svc","ConfigurationNames":["App"],"CertificateID":"","AllowUnsecureConnection":false},{"Name":"Second","ServerURL":"https://two.example.com/svc","ConfigurationNames":[],"AllowUnsecureConnection":false}],"ModuleManagers":[{"Name":"Mods","ServerURL":"https://mods.example.com/svc","AllowUnsecureConnection":false}],"ReportManagers":[{"Name":"Rep","ServerURL":"https://rep.example.com/svc","AllowUnsecureConnection":false}]}'
    $r = Invoke-LcmScript 'restore-lcm-mode' @('-SettingsFile', $f) @{}
    Assert-Ok $r
    Assert-Mof $r 'RefreshMode\s*=\s*"Pull"'
    Assert-Mof $r 'ConfigurationMode\s*=\s*"ApplyAndAutoCorrect"'
    Assert-Mof $r 'RefreshFrequencyMins\s*=\s*45'
    Assert-Mof $r 'ConfigurationModeFrequencyMins\s*=\s*25'
    Assert-Mof $r 'StatusRetentionTimeInDays\s*=\s*7'
    Assert-Mof $r '(?i)RebootNodeIfNeeded\s*=\s*True'
    # The values are data: nothing in them is evaluated.
    Assert ($r.Mof.Contains('https://pull.example.com/$env:TEMP/svc')) 'the URL was evaluated'
    foreach ($u in 'two', 'mods', 'rep') { Assert ($r.Mof.Contains("https://$u.example.com/svc")) "no block for $u" }
    Assert-Mof $r '"App"'
}
$compiled['restore-lcm-mode: minimal settings'] = {
    $f = New-SettingsFile '{"RefreshMode":"Push","ConfigurationMode":"ApplyAndMonitor","DownloadManagers":null,"ModuleManagers":[],"ReportManagers":[]}'
    $r = Invoke-LcmScript 'restore-lcm-mode' @('-SettingsFile', $f) @{}
    Assert-Ok $r
    Assert-Mof $r 'RefreshFrequencyMins\s*=\s*30'
    Assert-Mof $r 'ConfigurationModeFrequencyMins\s*=\s*15'
    Assert-Mof $r 'StatusRetentionTimeInDays\s*=\s*10'
    Assert-Mof $r 'ActionAfterReboot\s*=\s*"ContinueConfiguration"'
    Assert ($r.Mof -notmatch 'ServerURL') 'a manager was invented'
}
$compiled['restore-lcm-mode: bad settings file'] = {
    $r = Invoke-LcmScript 'restore-lcm-mode' @('-SettingsFile', (New-SettingsFile '{"RefreshMode":""}')) @{}
    Assert ($r.ExitCode -eq 1 -and $r.Stdout -eq '' -and $r.Mof -eq '') "exit $($r.ExitCode), stdout $($r.Stdout)"
}
foreach ($name in @($compiled.Keys | Sort-Object)) {
    if ($canCompile) { Test-Case $name $compiled[$name] } else { Skip-Case $name 'needs the DSC compiler of Windows PowerShell' }
}

function New-ConfDir([string[]]$files) {
    $d = New-Dir 'conf'
    New-Item -ItemType Directory -Path (Join-Path $d 'ConfigurationStatus') | Out-Null
    foreach ($f in $files) { [IO.File]::WriteAllText((Join-Path $d $f), $f) }
    return $d
}
$history = 'DSCStatusHistory.mof', (Join-Path 'ConfigurationStatus' '{A}-0.mof'), (Join-Path 'ConfigurationStatus' '{A}-0.details.json')
Test-Case 'clean-lcm: pending configuration and history' {
    $d = New-ConfDir (@('Current.mof', 'Previous.mof', 'Pending.mof') + $history)
    $b = Join-Path (New-Dir 'data') 'backup'
    $r = Invoke-AgentScript 'clean-lcm' @('-ConfigurationDir', $d, '-BackupDir', $b) @{ DSC_STUB_CONFDIR = $d }
    $j = Get-Json $r
    Assert ($r.ExitCode -eq 0 -and $j.PendingRemoved -eq $true -and $j.Moved -eq 3) "result: $($r.Stdout) $($r.Stderr)"
    Assert ($r.Stdout -match '"Problems":\[\]') "problems: $($r.Stdout)"
    $left = @(Get-ChildItem -LiteralPath $d -Recurse | Sort-Object Name | ForEach-Object { $_.Name }) -join ','
    Assert ($left -eq 'ConfigurationStatus,Current.mof,Previous.mof') "left: $left"
    Assert (@(Get-ChildItem -LiteralPath $b).Count -eq 3) 'the backup is not complete'
}
Test-Case 'clean-lcm: nothing to clean' {
    $d = New-ConfDir @('Current.mof'); $b = Join-Path (New-Dir 'data') 'backup'
    $j = Get-Json (Invoke-AgentScript 'clean-lcm' @('-ConfigurationDir', $d, '-BackupDir', $b) @{})
    Assert ($j.PendingRemoved -eq $false -and $j.Moved -eq 0 -and @($j.Problems).Count -eq 0) 'something was done'
    Assert (-not (Test-Path -LiteralPath $b)) 'an empty backup was created'
}
Test-Case 'clean-lcm: a problem does not stop the rest' {
    $d = New-ConfDir (@('Pending.mof') + $history); $b = New-Dir 'backup'
    [IO.File]::WriteAllText((Join-Path $b '{A}-0.mof'), 'already there')
    $r = Invoke-AgentScript 'clean-lcm' @('-ConfigurationDir', $d, '-BackupDir', $b) @{}
    $j = Get-Json $r
    Assert ($r.ExitCode -eq 0 -and $j.PendingRemoved -eq $false -and $j.Moved -eq 2) "result: $($r.Stdout)"
    Assert (@($j.Problems).Count -eq 2) "problems: $($j.Problems -join ' / ')"
}
