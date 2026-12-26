# Cases for tools/agent-spike/spike.ps1. Only what changes nothing on the machine: the
# steps themselves are for a real node.

$spike = Join-Path $repo (Join-Path 'tools' (Join-Path 'agent-spike' 'spike.ps1'))

function Invoke-Spike([string[]]$arguments) {
    $d = New-Dir 'spike'
    $file = Join-Path $d 'out.json'
    $all = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File',
        (Join-Path $here 'invoke.ps1'), $spike, '-ResultsPath', $file) + $arguments
    $r = Invoke-Process $shell $all @{ TEMP = $d; ProgramData = $d; ProgramFiles = $d }
    $json = $null
    if (Test-Path -LiteralPath $file) { $json = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($file)) }
    $left = @(Get-ChildItem -LiteralPath $d | Where-Object { $_.Name -ne 'out.json' })
    return [pscustomobject]@{ Run = $r; Json = $json; Left = $left }
}

Test-Case 'spike: the file parses and has every step' {
    $errors = $null
    [void][Management.Automation.Language.Parser]::ParseFile($spike, [ref]$null, [ref]$errors)
    Assert ($errors.Count -eq 0) "$($errors.Count) parse errors: $($errors | Select-Object -First 1)"
    $text = [IO.File]::ReadAllText($spike)
    Assert ($text -notmatch '[^\x00-\x7F]') 'the file is not ASCII'
    foreach ($i in (@(1..10) + 12, 13)) { Assert ($text.Contains(('$Steps[''S{0:00}'']' -f $i))) "no step S$i" }
}
Test-Case 'spike: read-only steps' {
    $x = Invoke-Spike @('-Step', 'S01,S09')
    Assert ($x.Run.ExitCode -eq 0) "exit $($x.Run.ExitCode): $($x.Run.Stderr)"
    Assert ((@($x.Json.steps | ForEach-Object { $_.id }) -join ',') -eq 'S01,S09') "steps: $($x.Json.steps | ForEach-Object { $_.id })"
    foreach ($s in $x.Json.steps) { Assert ($s.ok -and -not $s.skipped -and $s.raw_output) "$($s.id): $($s.error)" }
    Assert (@($x.Json.created).Count -eq 0 -and $x.Left.Count -eq 0) 'a read-only step created something'
}
Test-Case 'spike: without -Mutate the steps that change the machine are skipped' {
    $x = Invoke-Spike @('-Step', 'S02,S03,S05,S07,S08,S10,S12,S13')
    Assert (@($x.Json.steps).Count -eq 8) "steps: $(@($x.Json.steps).Count)"
    foreach ($s in $x.Json.steps) {
        Assert ($s.skipped -and -not $s.ok -and $s.reason -eq 'requires -Mutate') "$($s.id) is not skipped"
    }
    Assert (@($x.Json.created).Count -eq 0 -and $x.Left.Count -eq 0) 'a skipped step created something'
}
Test-Case 'spike: steps without their input are skipped, a wrong id stops' {
    $x = Invoke-Spike @('-Step', 'S04,S06')
    foreach ($s in $x.Json.steps) { Assert ($s.skipped -and $s.reason -like 'no -*') "$($s.id): $($s.reason) $($s.error)" }
    $x = Invoke-Spike @('-Step', 'S01,S14')
    Assert ($x.Run.ExitCode -eq 2 -and $null -eq $x.Json) "exit $($x.Run.ExitCode)"
}
Test-Case 'spike: text is bounded and has no secret' {
    $tokens = $null; $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($spike, [ref]$tokens, [ref]$errors)
    $f = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'ConvertTo-SafeText' }, $true)
    . ([scriptblock]::Create($f.Extent.Text))
    $t = ConvertTo-SafeText ('{"RegistrationKey":"abc-key","Password" : "pw"} http://user:pw@proxy' + [char]7 + "`t`r`n")
    Assert ($t -notmatch 'abc-key|pw' -and $t -notmatch '[\x00-\x08\x0B-\x1F]' -and $t.EndsWith("`t`n")) "text: $t"
    $t = ConvertTo-SafeText ('x' * 9000)
    Assert ($t.Length -eq 8192 + '...[truncated]'.Length -and $t.EndsWith('...[truncated]')) "length $($t.Length)"
}
