# clean-lcm.ps1 - remove what the LCM left behind once it is neutral, as JSON.
# Only "dsc-agent lcm neutralise" runs it.
#   - The pending configuration is removed: the LCM could resume it next to the agent.
#   - The DSC history is moved to a backup directory. On nodes that come from the LCM
#     it can be unreadable, and an old failure of the LCM is not one of the agent.
#   - Current.mof stays: it describes the node until the first apply of the agent.
# Arguments (allow-listed by psrun):
#   -ConfigurationDir <path>  the directory of the LCM (System32\Configuration)
#   -BackupDir <path>         new directory for the history
# stdout: PendingRemoved (Boolean), Moved (number), Problems (strings). A problem does
# not stop the rest. Exit code 0 when the script ran to its end.
param(
    [Parameter(Mandatory=$true)]
    [string]$ConfigurationDir,
    [Parameter(Mandatory=$true)]
    [string]$BackupDir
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

$problems = @()
$removed = $false
$pending = Join-Path $ConfigurationDir 'Pending.mof'
if (Test-Path -LiteralPath $pending) {
    try {
        Remove-DscConfigurationDocument @cim -Stage Pending -Force -ErrorAction Stop 3>$null | Out-Null
        $removed = -not (Test-Path -LiteralPath $pending)
        if (-not $removed) { $problems += 'the pending configuration is still there' }
    } catch {
        $problems += "the pending configuration was not removed: $($_.Exception.Message)"
    }
}

# .NET calls: the history can hold tens of thousands of files.
$moved = 0; $failed = 0; $reason = ''
$from = @()
$index = Join-Path $ConfigurationDir 'DSCStatusHistory.mof'
if ([IO.File]::Exists($index)) { $from += $index }
$status = Join-Path $ConfigurationDir 'ConfigurationStatus'
if ([IO.Directory]::Exists($status)) { $from += [IO.Directory]::GetFiles($status) }
if ($from.Count -gt 0) {
    try {
        [void][IO.Directory]::CreateDirectory($BackupDir)
        foreach ($file in $from) {
            try {
                [IO.File]::Move($file, (Join-Path $BackupDir ([IO.Path]::GetFileName($file))))
                $moved++
            } catch {
                $failed++
                if (-not $reason) { $reason = $_.Exception.Message }
            }
        }
    } catch {
        $problems += "the backup directory cannot be created: $($_.Exception.Message)"
    }
    if ($failed -gt 0) { $problems += "$failed file(s) of the DSC history were not moved: $reason" }
}

$out = [ordered]@{ PendingRemoved = $removed; Moved = $moved; Problems = @($problems) }
Write-Output (ConvertTo-AsciiJson (ConvertTo-Json -Compress -InputObject $out))
exit 0
