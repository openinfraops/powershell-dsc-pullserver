# invoke.ps1 <script> <arguments> - run one real agent script with the DSC stubs.
# stdout, stderr and the exit code are those of the script.
$script = $args[0]

# Compiling a configuration loads PSDesiredStateConfiguration, whose functions
# would replace the stubs. Load it first: the stubs are then defined last.
if ($PSVersionTable.PSVersion.Major -le 5) {
    Import-Module PSDesiredStateConfiguration 3>$null
}
# DSC_BENCH_INIT names a script that prepares a DSC compiler on a workstation
# whose PowerShell has none (see README.md). It is not set in CI.
if ($env:DSC_BENCH_INIT) { . $env:DSC_BENCH_INIT }
. (Join-Path $PSScriptRoot 'stubs.ps1')

$named = @{}
for ($i = 1; $i -lt $args.Count; $i++) {
    $name = ([string]$args[$i]).TrimStart('-')
    if ($i + 1 -lt $args.Count -and -not ([string]$args[$i + 1]).StartsWith('-')) {
        $named[$name] = $args[$i + 1]; $i++
    } else {
        $named[$name] = $true
    }
}
$global:LASTEXITCODE = 0
& $script @named
exit $LASTEXITCODE
