# run.ps1 - execute the real embedded scripts against the DSC stubs.
#
#   pwsh -NoProfile -File test/agent-scripts/run.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File test\agent-scripts\run.ps1
#
# Every case runs in a new process. Exit code 1 when a case fails. ASCII only;
# works with Windows PowerShell 5.1 and PowerShell 7 (no ?: and no ??).
param([string]$Only = '')
$ErrorActionPreference = 'Stop'

$here = $PSScriptRoot
$repo = Split-Path (Split-Path $here -Parent) -Parent
$scripts = Join-Path $repo (Join-Path 'internal' (Join-Path 'agent' 'scripts'))
$shell = (Get-Process -Id $PID).Path
# Compiling a meta-configuration needs Windows PowerShell (or DSC_BENCH_INIT).
$canCompile = ($env:OS -eq 'Windows_NT') -or [bool]$env:DSC_BENCH_INIT
$root = Join-Path ([IO.Path]::GetTempPath()) ('dsc-agent-bench-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
$script:failed = 0; $script:passed = 0; $script:skipped = 0
$stubNames = 'DSC_STUB_DIR', 'DSC_STUB_START', 'DSC_STUB_RUN', 'DSC_STUB_TEST', 'DSC_STUB_LCM', 'DSC_STUB_ERROR', 'DSC_STUB_SERVICE', 'DSC_STUB_FAIL', 'DSC_STUB_CONFDIR', 'DSC_AGENT_KEY'

function New-Dir([string]$name) {
    $d = Join-Path $root ($name + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $d | Out-Null
    return $d
}

# Invoke-Process returns the exit code, the raw stdout bytes and both texts.
function Invoke-Process([string]$exe, [string[]]$arguments, [hashtable]$environment) {
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = (@($arguments | ForEach-Object { '"' + $_ + '"' }) -join ' ')
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    foreach ($n in $stubNames) { if ($psi.EnvironmentVariables.ContainsKey($n)) { $psi.EnvironmentVariables.Remove($n) } }
    foreach ($k in $environment.Keys) { $psi.EnvironmentVariables[$k] = [string]$environment[$k] }
    $p = [Diagnostics.Process]::Start($psi)
    $errTask = $p.StandardError.ReadToEndAsync()
    $mem = New-Object IO.MemoryStream
    $p.StandardOutput.BaseStream.CopyTo($mem)
    $p.WaitForExit()
    $bytes = $mem.ToArray()
    return [pscustomobject]@{
        ExitCode = $p.ExitCode; Bytes = $bytes
        Stdout = [Text.Encoding]::UTF8.GetString($bytes).Trim(); Stderr = $errTask.Result
    }
}

function Invoke-AgentScript([string]$name, [string[]]$arguments, [hashtable]$environment) {
    $all = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File',
        (Join-Path $here 'invoke.ps1'), (Join-Path $scripts "$name.ps1")) + $arguments
    return Invoke-Process $shell $all $environment
}

function Assert([bool]$condition, [string]$message) { if (-not $condition) { throw $message } }

function Get-Json($result) {
    try { return ConvertFrom-Json -InputObject $result.Stdout } catch { throw "stdout is not one JSON object: $($result.Stdout)" }
}

function Test-Case([string]$name, [scriptblock]$body) {
    if ($Only -and $name -notlike $Only) { return }
    try {
        & $body
        $script:passed++
        Write-Host "PASS $name"
    } catch {
        $script:failed++
        Write-Host "FAIL $name : $($_.Exception.Message)"
    }
}

function Skip-Case([string]$name, [string]$why) {
    if ($Only -and $name -notlike $Only) { return }
    $script:skipped++
    Write-Host "SKIP $name : $why"
}

try {
    foreach ($f in @(Get-ChildItem -LiteralPath $here -Filter 'cases-*.ps1' | Sort-Object Name)) { . $f.FullName }
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host "agent-scripts: $script:passed passed, $script:failed failed, $script:skipped skipped"
if ($script:failed -gt 0 -or $script:passed -eq 0) { exit 1 }
exit 0
