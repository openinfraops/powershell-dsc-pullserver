# Cases for cmd/dsc-agent/install.ps1 with a fake binary (a shell script).

$installer = Join-Path $repo (Join-Path 'cmd' (Join-Path 'dsc-agent' 'install.ps1'))

# New-Node returns the directories of a node, a package with a fake dsc-agent.exe
# that logs its arguments, and a template that starts with a byte-order mark.
function New-Node {
    $n = @{ Package = (New-Dir 'package'); Stub = (New-Dir 'stub'); Root = (New-Dir 'node') }
    $n.Program = Join-Path $n.Root 'program'; $n.Data = Join-Path $n.Root 'data'
    $n.Config = Join-Path $n.Data 'config.json'
    $n.Binary = Join-Path $n.Package 'dsc-agent.exe'
    $n.Template = Join-Path $n.Package 'site.json'
    [IO.File]::WriteAllText($n.Template, '{"server_url":"https://dsc.example:8080"}', (New-Object Text.UTF8Encoding($true)))
    $sh = "#!/bin/sh`nif [ `"`$1`" = --config ]; then shift 2; fi`necho `"`$*`" >> `"`$DSC_STUB_DIR/calls.txt`"`n" +
        "if [ -n `"`$DSC_STUB_FAIL`" ]; then case `"`$*`" in `"`$DSC_STUB_FAIL`"*) echo refused >&2; exit 3;; esac; fi`n" +
        "if [ `"`$*`" = 'lcm show' ]; then cat `"`$DSC_STUB_DIR/lcm.json`"; fi`nexit 0`n"
    [IO.File]::WriteAllText((Join-Path $n.Stub 'lcm.json'), '{"refresh_mode":"Pull","configuration_mode":"ApplyAndMonitor","action_after_reboot":"ContinueConfiguration"}')
    [IO.File]::WriteAllText($n.Binary, $sh)
    & chmod +x $n.Binary
    return $n
}

function Invoke-Install($n, [string[]]$arguments, [hashtable]$environment) {
    $environment.DSC_STUB_DIR = $n.Stub
    $all = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $here 'invoke.ps1'), $installer,
        '-BinaryPath', $n.Binary, '-ProgramDir', $n.Program, '-DataDir', $n.Data) + $arguments
    $r = Invoke-Process $shell $all $environment
    $calls = ''; $file = Join-Path $n.Stub 'calls.txt'
    if (Test-Path -LiteralPath $file) { $calls = ([IO.File]::ReadAllText($file).Trim() -replace "`n", ' | ') }
    $r | Add-Member -NotePropertyName Calls -NotePropertyValue $calls
    return $r
}
function Assert-Calls($r, [int]$code, [string]$want) {
    Assert ($r.ExitCode -eq $code) "exit code $($r.ExitCode), want $code : $($r.Stderr)"
    Assert ($r.Calls -eq $want) "calls: $($r.Calls)"
}
function Assert-Untouched($n) { Assert (@(Get-ChildItem -LiteralPath $n.Root -Force).Count -eq 0) 'the node was changed' }

$install = [ordered]@{}
$install['install: order of the steps'] = {
    $n = New-Node; $key = Join-Path $n.Package 'reg.key'; [IO.File]::WriteAllText($key, 'k')
    $r = Invoke-Install $n @('-ConfigTemplate', $n.Template, '-KeyFile', $key) @{}
    Assert-Calls $r 0 "config validate $($n.Template) | install | cert install --renew | lcm show | lcm neutralise | enroll --key-file $key | Start-Service"
    $bytes = [IO.File]::ReadAllBytes($n.Config)
    Assert ($bytes[0] -eq 0x7B) "config.json starts with byte $($bytes[0]): a byte-order mark"
    Assert (Test-Path -LiteralPath (Join-Path $n.Program 'dsc-agent.exe')) 'the binary was not copied'
}
$install['install: key in the environment'] = {
    $n = New-Node
    $r = Invoke-Install $n @('-ConfigTemplate', $n.Template) @{ DSC_AGENT_KEY = 'k' }
    Assert-Calls $r 0 "config validate $($n.Template) | install | cert install --renew | lcm show | lcm neutralise | enroll | Start-Service"
}
$install['install: no key prints the command'] = {
    $n = New-Node
    $r = Invoke-Install $n @('-ConfigTemplate', $n.Template) @{}
    Assert-Calls $r 0 "config validate $($n.Template) | install | cert install | lcm show | lcm neutralise | Start-Service"
    Assert ($r.Stdout -like '*enroll --key-file*') "stdout: $($r.Stdout)"
}
$install['install: upgrade keeps config.json'] = {
    $n = New-Node; New-Item -ItemType Directory -Path $n.Data | Out-Null
    [IO.File]::WriteAllText($n.Config, 'operator settings')
    $r = Invoke-Install $n @('-ConfigTemplate', $n.Template) @{ DSC_STUB_SERVICE = 'running' }
    Assert-Calls $r 0 "config validate $($n.Config) | Stop-Service | install | cert install | lcm neutralise | Start-Service"
    Assert ([IO.File]::ReadAllText($n.Config) -eq 'operator settings') 'config.json was overwritten'
}
$install['install: upgrade replaces the binary'] = {
    $n = New-Node; New-Item -ItemType Directory -Path $n.Program | Out-Null
    $exe = Join-Path $n.Program 'dsc-agent.exe'
    [IO.File]::WriteAllText($exe, 'old'); [IO.File]::WriteAllText("$exe.old-1", 'older')
    $r = Invoke-Install $n @('-ConfigTemplate', $n.Template) @{}
    Assert ($r.ExitCode -eq 0) "exit code $($r.ExitCode): $($r.Stderr)"
    Assert ([IO.File]::ReadAllText($exe) -eq [IO.File]::ReadAllText($n.Binary)) 'the binary was not replaced'
    Assert (@(Get-ChildItem -LiteralPath $n.Program -Force).Count -eq 1) 'an old binary was left'
}
$install['install: warns about other reboot settings'] = {
    $n = New-Node
    [IO.File]::WriteAllText((Join-Path $n.Stub 'lcm.json'), '{"refresh_mode":"Pull","configuration_mode":"ApplyAndMonitor","reboot_node_if_needed":true,"action_after_reboot":"StopConfiguration"}')
    $r = Invoke-Install $n @('-ConfigTemplate', $n.Template) @{}
    Assert ($r.ExitCode -eq 0) "exit code $($r.ExitCode): $($r.Stderr)"
    Assert ($r.Stdout -like '*RebootNodeIfNeeded = True*reboot_if_needed = False*') "stdout: $($r.Stdout)"
    Assert ($r.Stdout -like '*ActionAfterReboot = StopConfiguration*ContinueConfiguration*') "stdout: $($r.Stdout)"
    Assert ([IO.File]::ReadAllText($n.Config) -eq '{"server_url":"https://dsc.example:8080"}') 'the template was changed'
    # The same settings: no warning.
    $r = Invoke-Install (New-Node) @('-ConfigTemplate', $n.Template) @{}
    Assert ($r.Stdout -notlike '*WARNING*') "unexpected warning: $($r.Stdout)"
}
$install['install: no template'] = {
    $n = New-Node; $r = Invoke-Install $n @() @{}
    Assert-Calls $r 1 ''; Assert-Untouched $n
    Assert ($r.Stderr -like '*ConfigTemplate*') "stderr: $($r.Stderr)"
}
$install['install: bad template'] = {
    $n = New-Node; $r = Invoke-Install $n @('-ConfigTemplate', $n.Template) @{ DSC_STUB_FAIL = 'config validate'; DSC_STUB_SERVICE = 'running' }
    Assert-Calls $r 1 "config validate $($n.Template)"; Assert-Untouched $n
}
$install['install: missing key file'] = {
    $n = New-Node; $r = Invoke-Install $n @('-ConfigTemplate', $n.Template, '-KeyFile', (Join-Path $n.Package 'none')) @{}
    Assert-Calls $r 1 ''; Assert-Untouched $n
}
$install['install: missing binary'] = {
    $n = New-Node; Remove-Item -LiteralPath $n.Binary; $r = Invoke-Install $n @('-ConfigTemplate', $n.Template) @{}
    Assert-Calls $r 1 ''; Assert-Untouched $n
}
$install['install: stops when the service cannot be installed'] = {
    $n = New-Node; $r = Invoke-Install $n @('-ConfigTemplate', $n.Template) @{ DSC_STUB_FAIL = 'install'; DSC_AGENT_KEY = 'k' }
    Assert-Calls $r 1 "config validate $($n.Template) | install"
}
$install['install: stops when the certificate cannot be installed'] = {
    $n = New-Node; $r = Invoke-Install $n @('-ConfigTemplate', $n.Template) @{ DSC_STUB_FAIL = 'cert install'; DSC_AGENT_KEY = 'k' }
    Assert-Calls $r 1 "config validate $($n.Template) | install | cert install --renew"
    Assert ($r.Stderr -like '*not enrolled*') "stderr: $($r.Stderr)"
}
$install['install: stops when the LCM is not neutralised'] = {
    $n = New-Node; $r = Invoke-Install $n @('-ConfigTemplate', $n.Template) @{ DSC_STUB_FAIL = 'lcm neutralise'; DSC_AGENT_KEY = 'k' }
    Assert-Calls $r 1 "config validate $($n.Template) | install | cert install --renew | lcm show | lcm neutralise"
    Assert ($r.Stderr -like '*not enrolled*') "stderr: $($r.Stderr)"
}
$install['install: stops when the enrolment fails'] = {
    $n = New-Node; $r = Invoke-Install $n @('-ConfigTemplate', $n.Template) @{ DSC_STUB_FAIL = 'enroll'; DSC_AGENT_KEY = 'k' }
    Assert-Calls $r 1 "config validate $($n.Template) | install | cert install --renew | lcm show | lcm neutralise | enroll"
}
foreach ($name in $install.Keys) {
    if ($env:OS -ne 'Windows_NT') { Test-Case $name $install[$name] } else { Skip-Case $name 'the fake binary is a shell script (Linux job)' }
}
