<#
.SYNOPSIS
  dsc-agent Windows spike: does on a real node what the agent relies on, and records
  the raw results. README.md has the steps S01 to S13 and the VERIFY rows.

.DESCRIPTION
  Runs once on a Windows Server 2019 / 2022 (or 2016 / 2025) node to answer the
  Windows-only unknowns that a Linux build cannot: the certificate key provider
  and exportability, the LCM settings and defaults, the meta-configuration that
  makes the LCM inert while Start-DscConfiguration still works, the MOF file
  name the LCM expects, and the LCM device setting field name.

  The script is safe by default: it only reads, never mutates. A step that changes
  the machine needs -Mutate; without it the step is recorded as skipped. TAKE A
  SNAPSHOT of the VM first: a pull node loses its registration key, which cannot be
  read back, and its current configuration documents are replaced.

  It never contacts the Internet (S04 contacts only -ServerUrl). It records what
  happened, it does not interpret. Windows PowerShell 5.1, as administrator.

  Two older probes have their own switches:

    -CertProbe  create a throwaway self-signed certificate, report its key
                provider / exportability / EKUs, then delete it.
    -LcmProbe   compile and apply the neutralise meta-configuration, capture the
                resulting LCM settings, then restore the original settings.

  The default run still writes a spike-results.json (see -ResultsPath) with the
  environment, the LCM settings and (when a switch was passed) the probe
  outcomes. The maintainer commits these as
  doc/agent/spike/spike-results-<os>.json.

.PARAMETER ResultsPath
  Where to write the JSON results. Defaults to .\spike-results.json.

.PARAMETER CertProbe
  Create and inspect a throwaway certificate, then delete it.

.PARAMETER LcmProbe
  Apply the neutralise meta-configuration and restore the original settings.

.PARAMETER CertificateID
  The certificate thumbprint to use for the LCM meta-configuration when
  -LcmProbe is given. When omitted the meta-configuration uses the current LCM
  CertificateID (read from Get-DscLocalConfigurationManager).

.PARAMETER Step
  One or more of S01 to S13. Empty: only the read-only blocks.

.PARAMETER All
  Every step: S01 to S09, S11, S12, S13, then S10. At least 40 minutes with -Mutate.

.PARAMETER Mutate
  Allow the steps that change the machine. What they create is removed at the end.

.PARAMETER ServerUrl
  https://host[:port] of the pull server, used by S04 only.

.PARAMETER WaitMinutes
  How long S06, and S13 (at least 20), wait to see what the LCM does by itself.
#>
[CmdletBinding()]
param(
    [string]$ResultsPath = ".\spike-results.json",
    [switch]$CertProbe,
    [switch]$LcmProbe,
    [string]$CertificateID,
    [string[]]$Step,
    [switch]$All,
    [switch]$Mutate,
    [string]$ServerUrl,
    [int]$WaitMinutes = 0
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

function New-FreshResult {
    return [ordered]@{
        os                     = $null
        powershell_version     = $null
        windowspowershell      = $null
        systemroot             = $null
        dotnet_version         = $null
        lcm                    = [ordered]@{}
        certificate            = [ordered]@{}
        lcm_neutral_probe      = [ordered]@{}
        mof_target_name        = $null
        notes                  = [System.Collections.Generic.List[string]]::new()
        probes                 = [System.Collections.Generic.List[object]]::new()
        steps                  = [System.Collections.Generic.List[object]]::new()
        created                = [System.Collections.Generic.List[string]]::new()
        removed                = [System.Collections.Generic.List[string]]::new()
    }
}

function Write-Probe {
    param($Result, [string]$Id, [string]$Summary, [string]$Status)
    $Result.probes.Add([ordered]@{
        id      = $Id
        status  = $Status
        summary = $Summary
    })
}

# ---------------------------------------------------------------------------
# Helpers of the steps S01 to S13
# ---------------------------------------------------------------------------
$SpikeSubject = 'CN=dsc-agent-spike'
$SpikeTemp = Join-Path $env:TEMP 'DscAgentSpike'
$SpikeData = Join-Path $env:ProgramData 'DscAgentSpike'
$ModuleDir = Join-Path $env:ProgramFiles 'WindowsPowerShell\Modules\DscAgentSpikeModule'

# ConvertTo-SafeText: every string of the steps goes through it. No control character
# (except tab and newline), no secret, a bounded length.
function ConvertTo-SafeText {
    param([string]$Text, [int]$Max = 8192)
    if (-not $Text) { return '' }
    $t = $Text -replace "`r`n", "`n" -replace '[\x00-\x08\x0B-\x1F]', ''
    $t = $t -replace '(?i)("(RegistrationKey|Password)"\s*:\s*")[^"]+"', '$1<removed>"'
    $t = $t -replace '://[^/\s:@"]+:[^/\s@"]+@', '://<removed>@'
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max) + '...[truncated]' }
    return $t
}

function Add-Created([string]$What) { $r.created.Add($What) }
function Add-Removed([string]$What) { $r.removed.Add($What) }

function Save-Result {
    $r | ConvertTo-Json -Depth 8 | Set-Content -Path $ResultsPath -Encoding UTF8
}

# Invoke-Native runs a program and returns its exit code and both streams. A program
# that cannot be started is a result, not an exception.
function Invoke-Native {
    param([string]$File, [string]$Arguments, [int]$Max = 2000)
    $out = [ordered]@{ command = "$File $Arguments"; exit_code = $null; stdout = ''; stderr = '' }
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $File
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    try {
        $p = [Diagnostics.Process]::Start($psi)
    } catch {
        $out.stderr = ConvertTo-SafeText $_.Exception.Message $Max
        return $out
    }
    $o = $p.StandardOutput.ReadToEndAsync()
    $e = $p.StandardError.ReadToEndAsync()
    $p.WaitForExit()
    $out.exit_code = $p.ExitCode
    $out.stdout = ConvertTo-SafeText $o.Result $Max
    $out.stderr = ConvertTo-SafeText $e.Result $Max
    return $out
}

# The two work directories. The one under ProgramData holds scripts that SYSTEM runs:
# only SYSTEM and the administrators can write there.
function Initialize-SpikeDir {
    if ($script:dirsReady) { return }
    foreach ($d in $SpikeTemp, $SpikeData) {
        $old = Get-Item -LiteralPath $d -Force -ErrorAction SilentlyContinue
        if ($old) {
            if ($old.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$d is a link, remove it first" }
            Remove-Item -LiteralPath $d -Recurse -Force
        }
        New-Item -ItemType Directory -Path $d | Out-Null
        Add-Created "directory $d"
    }
    $acl = Invoke-Native 'icacls.exe' ('"' + $SpikeData + '" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F')
    if ($acl.exit_code -ne 0) { throw "the work directory cannot be protected: $($acl.stderr)" }
    $script:dirsReady = $true
}

function New-SpikeDir([string]$Name) {
    Initialize-SpikeDir
    $d = Join-Path $SpikeTemp ($Name + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $d | Out-Null
    return $d
}

# Put before each script that Invoke-SpikeScript runs.
$ScriptPrologue = @'
$p = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText([IO.Path]::ChangeExtension($PSCommandPath, '.params.json')))
function Complete-Spike($value) {
    [IO.File]::WriteAllText($p.Out + '.tmp', (ConvertTo-Json -Depth 6 -InputObject $value))
    [IO.File]::Move($p.Out + '.tmp', $p.Out)
}

'@

# Invoke-SpikeScript runs a script file in a new powershell.exe, as SYSTEM (a scheduled
# task) or as the current user. The script reads its parameters from a JSON file and
# writes one JSON file, which is returned as an object.
function Invoke-SpikeScript {
    param([string]$Name, [string]$Text, [hashtable]$Parameters, [switch]$AsSystem, [int]$TimeoutSeconds = 60)
    Initialize-SpikeDir
    $file = Join-Path $SpikeData "$Name.ps1"
    $out = Join-Path $SpikeData "$Name.out.json"
    if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Force }
    $all = @{ Out = $out }
    foreach ($k in $Parameters.Keys) { $all[$k] = $Parameters[$k] }
    [IO.File]::WriteAllText($file, $ScriptPrologue + $Text)
    [IO.File]::WriteAllText((Join-Path $SpikeData "$Name.params.json"), (ConvertTo-Json -Depth 6 -InputObject $all))
    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' + $file
    if (-not $AsSystem) {
        $c = Invoke-Native 'powershell.exe' $arguments
        if (-not (Test-Path -LiteralPath $out)) { throw "the script $Name gave no result: $($c.stderr)" }
        return ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($out))
    }
    $task = "DscAgentSpike-$Name"
    $c = Invoke-Native 'schtasks.exe' ('/Create /TN "' + $task + '" /TR "powershell.exe ' + $arguments + '" /RU SYSTEM /SC ONCE /ST 00:00 /F')
    if ($c.exit_code -ne 0) { throw "schtasks /Create: $($c.stderr)" }
    Add-Created "scheduled task $task"
    try {
        $c = Invoke-Native 'schtasks.exe' ('/Run /TN "' + $task + '"')
        if ($c.exit_code -ne 0) { throw "schtasks /Run: $($c.stderr)" }
        $limit = (Get-Date).AddSeconds($TimeoutSeconds)
        while (-not (Test-Path -LiteralPath $out) -and (Get-Date) -lt $limit) { Start-Sleep -Milliseconds 500 }
    } finally {
        if (-not (Test-Path -LiteralPath $out)) { Invoke-Native 'schtasks.exe' ('/End /TN "' + $task + '"') | Out-Null }
        $c = Invoke-Native 'schtasks.exe' ('/Delete /TN "' + $task + '" /F')
        if ($c.exit_code -eq 0) { Add-Removed "scheduled task $task" }
    }
    if (-not (Test-Path -LiteralPath $out)) { throw "the SYSTEM task $task gave no result in $TimeoutSeconds seconds" }
    return ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($out))
}

# Invoke-DscCompile compiles the text of a configuration named SpikeConfig. The text is
# compiled when a step needs it: a machine that cannot parse it still runs the others.
function Invoke-DscCompile([string]$Text, [string]$Dir, [hashtable]$Parameters = @{}) {
    . ([scriptblock]::Create($Text))
    SpikeConfig -OutputPath $Dir @Parameters 3>$null | Out-Null
}

$LcmConfigText = @'
[DscLocalConfigurationManager()]
Configuration SpikeConfig {
    param($Lcm)
    Node 'localhost' {
        Settings {
            RefreshMode                    = $Lcm.RefreshMode
            ConfigurationMode              = $Lcm.ConfigurationMode
            ConfigurationModeFrequencyMins = $Lcm.ConfigurationModeFrequencyMins
            RefreshFrequencyMins           = $Lcm.RefreshFrequencyMins
            RebootNodeIfNeeded             = $Lcm.RebootNodeIfNeeded
            ActionAfterReboot              = $Lcm.ActionAfterReboot
            AllowModuleOverwrite           = $Lcm.AllowModuleOverwrite
            CertificateID                  = $Lcm.CertificateID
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
'@

$NeutralConfigText = @'
[DscLocalConfigurationManager()]
Configuration SpikeConfig {
    param([string]$Certificate)
    Node 'localhost' {
        if ($Certificate) {
            Settings { RefreshMode = 'Push'; ConfigurationMode = 'ApplyOnly'; RebootNodeIfNeeded = $false; ActionAfterReboot = 'StopConfiguration'; CertificateID = $Certificate }
        } else {
            Settings { RefreshMode = 'Push'; ConfigurationMode = 'ApplyOnly'; RebootNodeIfNeeded = $false; ActionAfterReboot = 'StopConfiguration' }
        }
    }
}
'@

$FileConfigText = @'
Configuration SpikeConfig {
    param([string]$Target, [string]$Path, [string]$Contents)
    Import-DscResource -ModuleName PSDesiredStateConfiguration
    Node $Target {
        File F { DestinationPath = $Path; Contents = $Contents; Ensure = 'Present' }
    }
}
'@

# A resource that always fails. SetScript is a parameter: see Get-FailingScript.
$FailConfigText = @'
Configuration SpikeConfig {
    param([string]$Target, [string]$Set)
    Import-DscResource -ModuleName PSDesiredStateConfiguration
    Node $Target {
        Script AlwaysFails { GetScript = '@{ Result = "spike" }'; TestScript = '$false'; SetScript = $Set }
    }
}
'@

# The message has accents, given as numbers because this file is ASCII. With a log, each
# run of the resource first appends the time to it.
function Get-FailingScript([string]$Log) {
    $set = 'throw ("Acc" + [char]0xE8 + "s refus" + [char]0xE9 + " (spike)")'
    if ($Log) { $set = "Add-Content -LiteralPath '$Log' -Value (Get-Date).ToString('o')`n" + $set }
    return $set
}

function ConvertTo-ManagerList($List) {
    foreach ($m in @($List)) {
        if ($null -eq $m -or -not $m.ServerURL) { continue }
        $names = $null; $cert = $null
        if (@($m.ConfigurationNames | Where-Object { $_ }).Count -gt 0) { $names = [string[]]@($m.ConfigurationNames) }
        if ($m.CertificateID) { $cert = [string]$m.CertificateID }
        [pscustomobject]@{
            Name = ([string]$m.ResourceId -replace '^\[[^\]]*\]', ''); ServerURL = [string]$m.ServerURL
            ConfigurationNames = $names; CertificateID = $cert; AllowUnsecureConnection = [bool]$m.AllowUnsecureConnection
        }
    }
}

# ConvertTo-LcmModel keeps the values that a meta-configuration can put back.
function ConvertTo-LcmModel($Lcm) {
    $id = $null
    if ($Lcm.CertificateID) { $id = [string]$Lcm.CertificateID }
    return [pscustomobject]@{
        RefreshMode = [string]$Lcm.RefreshMode; ConfigurationMode = [string]$Lcm.ConfigurationMode
        ConfigurationModeFrequencyMins = [uint32]$Lcm.ConfigurationModeFrequencyMins
        RefreshFrequencyMins = [uint32]$Lcm.RefreshFrequencyMins
        RebootNodeIfNeeded = [bool]$Lcm.RebootNodeIfNeeded; ActionAfterReboot = [string]$Lcm.ActionAfterReboot
        AllowModuleOverwrite = [bool]$Lcm.AllowModuleOverwrite; CertificateID = $id
        DownloadManagers = @(ConvertTo-ManagerList $Lcm.ConfigurationDownloadManagers)
        ModuleManagers = @(ConvertTo-ManagerList $Lcm.ResourceModuleManagers)
        ReportManagers = @(ConvertTo-ManagerList $Lcm.ReportManagers)
    }
}

# Save-OriginalLcm keeps the settings of the machine before the first change.
function Save-OriginalLcm {
    if ($script:original) { return }
    $lcm = Get-DscLocalConfigurationManager -ErrorAction Stop 3>$null
    if (-not $lcm.RefreshMode -or -not $lcm.ConfigurationMode) { throw 'the LCM cannot be read, nothing is changed' }
    $script:original = ConvertTo-LcmModel $lcm
    $script:originalRetention = [int]$lcm.StatusRetentionTimeInDays
    $script:originalConfigurationID = [string]$lcm.ConfigurationID
    $lost = @($lcm.PartialConfigurations | Where-Object { $_ }).Count
    foreach ($m in @($lcm.ConfigurationDownloadManagers) + @($lcm.ResourceModuleManagers)) {
        if ($m -and -not $m.ServerURL) { $lost++ }
    }
    if ($lost -gt 0) { $r.notes.Add("$lost managers or partial configurations of this LCM cannot be restored by the script") }
    if (@($script:original.DownloadManagers).Count -gt 0) {
        $r.notes.Add('this node had a pull server: its registration key cannot be read back, so it is not restored')
    }
}

function Add-LcmChange {
    if (-not $script:lcmChanged) { $script:lcmChanged = $true; Add-Created 'LCM settings' }
}

function Set-SpikeLcm([string]$Text, [hashtable]$Parameters, [string]$Name) {
    Save-OriginalLcm
    $dir = New-SpikeDir $Name
    Invoke-DscCompile $Text $dir $Parameters
    Add-LcmChange
    Set-DscLocalConfigurationManager -Path $dir -Force -ErrorAction Stop 3>$null | Out-Null
}

function Set-NeutralLcm {
    $thumb = ''
    if ($script:spikeCert) { $thumb = $script:spikeCert.Thumbprint }
    Set-SpikeLcm $NeutralConfigText @{ Certificate = $thumb } 'meta'
}

function Add-SpikeDocument {
    if (-not $script:documents) { $script:documents = $true; Add-Created 'DSC configuration documents' }
}

# Remove-SpikeDocument forgets the configurations that the steps applied. It runs before
# the LCM is restored, so it never removes one that the LCM pulled again.
function Remove-SpikeDocument {
    if (-not $script:documents) { return }
    Remove-DscConfigurationDocument -Stage Current, Pending, Previous -Force -ErrorAction Stop 3>$null
    $script:documents = $false
    Add-Removed 'DSC configuration documents'
}

function Restore-OriginalLcm {
    Remove-SpikeDocument
    Set-SpikeLcm $LcmConfigText @{ Lcm = $script:original } 'restore'
    $script:lcmChanged = $false
    Add-Removed 'LCM settings'
}

function Get-LcmSummary {
    $lcm = Get-DscLocalConfigurationManager -ErrorAction Stop 3>$null
    $m = ConvertTo-LcmModel $lcm
    return [ordered]@{
        RefreshMode = $m.RefreshMode; ConfigurationMode = $m.ConfigurationMode; RebootNodeIfNeeded = $m.RebootNodeIfNeeded
        ActionAfterReboot = $m.ActionAfterReboot; CertificateID = $m.CertificateID; AgentId = [string]$lcm.AgentId
        LCMState = [string]$lcm.LCMState; LCMStateDetail = (ConvertTo-SafeText ([string]$lcm.LCMStateDetail) 300)
        managers = @($m.DownloadManagers).Count + @($m.ModuleManagers).Count + @($m.ReportManagers).Count
    }
}

function Get-DscEvent([datetime]$Since) {
    $log = 'Microsoft-Windows-DSC/Operational'
    if (-not (Get-WinEvent -ListLog $log -ErrorAction SilentlyContinue)) { return [ordered]@{ log = 'absent' } }
    $start = $Since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture)
    # No event at all is an error for Get-WinEvent, and a normal answer here.
    $list = @(Get-WinEvent -LogName $log -FilterXPath "*[System[TimeCreated[@SystemTime>='$start']]]" -ErrorAction SilentlyContinue)
    return [ordered]@{
        since = $start; count = $list.Count
        ids = @($list | Group-Object Id | ForEach-Object { "$($_.Name) x $($_.Count)" })
        first = @($list | Sort-Object TimeCreated | Select-Object -First 20 | ForEach-Object {
            ConvertTo-SafeText ($_.TimeCreated.ToString('o') + ' ' + $_.Id + ' ' + ($_.Message -replace '\s+', ' ')) 150
        })
    }
}

function Wait-Minute([int]$Minutes, [string]$Why) {
    for ($i = 1; $i -le $Minutes; $i++) {
        Start-Sleep -Seconds 60
        Write-Host "${Why}: $i of $Minutes minutes"
    }
}

function Get-RunSummary {
    try {
        $s = @(Get-DscConfigurationStatus -ErrorAction Stop 3>$null)[0]
        return "Status=$($s.Status) Type=$($s.Type) Mode=$($s.Mode)"
    } catch { return ConvertTo-SafeText $_.Exception.Message 300 }
}

# Start-SpikeDsc applies a directory and returns all the text, exception included.
function Start-SpikeDsc([string]$Path) {
    Add-SpikeDocument
    $text = ''; $failure = ''
    try {
        $text = (Start-DscConfiguration -Path $Path -Wait -Force -Verbose -ErrorAction Stop 3>&1 4>&1 | Out-String)
    } catch { $failure = $_.Exception.Message }
    return [ordered]@{ exception = (ConvertTo-SafeText $failure 500); output = (ConvertTo-SafeText $text 700) }
}

function Add-SpikeCertificate([string]$Thumbprint) {
    $script:certs += $Thumbprint
    Add-Created "certificate $Thumbprint"
}

function Get-SpikeCertificate {
    if ($script:spikeCert) { return $script:spikeCert }
    $cert = New-SelfSignedCertificate -Subject $SpikeSubject -Type DocumentEncryptionCert -KeyAlgorithm RSA -KeyLength 2048 `
        -KeyExportPolicy NonExportable -Provider 'Microsoft Enhanced RSA and AES Cryptographic Provider' `
        -CertStoreLocation Cert:\LocalMachine\My -TextExtension @('2.5.29.37={text}1.3.6.1.4.1.311.80.1,1.3.6.1.5.5.7.3.2')
    Add-SpikeCertificate $cert.Thumbprint
    $script:spikeCert = $cert
    return $cert
}

function Get-KeyFact($Cert) {
    $f = [ordered]@{
        thumbprint = $Cert.Thumbprint; subject = $Cert.Subject; has_private_key = $Cert.HasPrivateKey
        ekus = @($Cert.EnhancedKeyUsageList | ForEach-Object { "$($_.FriendlyName) ($($_.ObjectId))" })
    }
    try {
        $f.key_type = $Cert.PrivateKey.GetType().FullName
        $info = $Cert.PrivateKey.CspKeyContainerInfo
        $f.provider = [string]$info.ProviderName; $f.exportable = [string]$info.Exportable; $f.key_number = [string]$info.KeyNumber
    } catch { $f.key_error = ConvertTo-SafeText $_.Exception.Message 500 }
    return $f
}

# The agent's own scripts: from the repository, or from a "scripts" directory next to
# this file when only the spike was copied to the machine.
function Get-AgentScript([string]$Name) {
    foreach ($d in (Join-Path $PSScriptRoot '..\..\internal\agent\scripts'), (Join-Path $PSScriptRoot 'scripts')) {
        $f = Join-Path $d "$Name.ps1"
        if (Test-Path -LiteralPath $f) { return (Resolve-Path -LiteralPath $f).ProviderPath }
    }
    Stop-Step 'the scripts of the agent are not here: keep the layout of the repository'
}

# Stop-Step ends a step that cannot run here. It is recorded as skipped.
function Stop-Step([string]$Reason) { throw (New-Object OperationCanceledException $Reason) }

# "powershell -File" gives "S01,S09" as one string. A wrong id stops before anything.
$wanted = @($Step | Where-Object { $_ } | ForEach-Object { $_.Split(',') } | ForEach-Object { $_.Trim().ToUpperInvariant() })
$unknown = @($wanted | Where-Object { $_ -notmatch '^S(0[1-9]|1[0-3])$' })
if ($unknown.Count -gt 0) {
    [Console]::Error.WriteLine("unknown step: $($unknown -join ', ')")
    exit 2
}

$certs = @(); $spikeCert = $null; $original = $null; $lcmChanged = $false
$documents = $false; $module = $false; $dirsReady = $false; $neutralSince = $null

$r = New-FreshResult
$r.os = (Get-CimInstance Win32_OperatingSystem | ForEach-Object { "$($_.Caption) ($($_.Version))" })
$r.powershell_version = $PSVersionTable.PSVersion.ToString()
$r.windowspowershell = ($PSVersionTable.PSEdition -eq 'Desktop')
$r.systemroot = $env:SystemRoot
try { $r.dotnet_version = [System.Environment]::Version.ToString() } catch { }

# --- LCM settings (read-only; V-002, V-021, V-031) ---
try {
    $dsc = Get-DscLocalConfigurationManager
    $r.lcm = [ordered]@{
        RefreshMode                   = $dsc.RefreshMode
        ConfigurationMode             = $dsc.ConfigurationMode
        ConfigurationModeFrequencyMins = $dsc.ConfigurationModeFrequencyMins
        RefreshFrequencyMins          = $dsc.RefreshFrequencyMins
        RebootNodeIfNeeded            = $dsc.RebootNodeIfNeeded
        AllowModuleOverwrite          = $dsc.AllowModuleOverwrite
        CertificateID                 = $dsc.CertificateID
        LCMVersion                    = $dsc.LCMVersion
        StatusRetentionTimeInDays     = $dsc.StatusRetentionTimeInDays
        ConfigurationDownloadManagers = @($dsc.ConfigurationDownloadManagers | ForEach-Object { $_.Namespace })
        ReportManagers                = @($dsc.ReportManagers | ForEach-Object { $_.Namespace })
    }
    Write-Probe $r 'V-021 lcm-read' 'Get-DscLocalConfigurationManager parsed into the Settings model' 'ok'
} catch {
    $r.notes.Add("LCM read failed: $($_.Exception.Message)")
    Write-Probe $r 'V-021 lcm-read' "LCM read failed: $($_.Exception.Message)" 'fail'
}

# --- Certificate probe (V-012, V-013, V-036) ---
if ($CertProbe) {
    try {
        $cert = New-SelfSignedCertificate `
            -Subject $SpikeSubject `
            -CertStoreLocation "Cert:\LocalMachine\My" `
            -KeyExportPolicy NonExportable `
            -KeySpec KeyExchange `
            -KeyAlgorithm RSA `
            -KeyLength 2048 `
            -NotAfter (Get-Date).AddDays(2)
        try {
            $r.certificate = [ordered]@{
                thumbprint    = $cert.Thumbprint
                algorithm     = $cert.PublicKey.Oid.FriendlyName
                key_size      = $cert.PublicKey.Key.KeySize
                not_after     = $cert.NotAfter.ToString('o')
                ekus          = @($cert.Extensions | ForEach-Object { $_.Oid.FriendlyName })
            }
            # The provider/exportability details depend on whether the key is a
            # CSP (CAPI) or CNG key; report what we can without failing the probe.
            try {
                $priv = $cert.PrivateKey
                $r.certificate.has_private_key = ($null -ne $priv)
                if ($priv) {
                    $csp = $priv.CspKeyContainerInfo
                    $r.certificate.key_provider = if ($csp) { $csp.ProviderName } else { $null }
                    $r.certificate.private_key_exportable = if ($csp) { $csp.Exportable } else { $null }
                }
            } catch {
                $r.certificate.key_provider = "unreadable ($($_.Exception.Message))"
                $r.certificate.private_key_exportable = $null
            }
            Write-Probe $r 'V-013 cert-key-provider' "Key provider / exportability / EKUs captured" 'ok'
        } finally {
            Remove-Item "Cert:\LocalMachine\My\$($cert.Thumbprint)" -Force -ErrorAction SilentlyContinue
        }
    } catch {
        $r.notes.Add("Certificate probe failed: $($_.Exception.Message)")
        Write-Probe $r 'V-013 cert-key-provider' "Certificate probe failed: $($_.Exception.Message)" 'fail'
    }
}

# --- LCM neutralise / restore probe (V-031, V-032) ---
if ($LcmProbe) {
    $prevRefresh = $r.lcm.RefreshMode
    $prevConfig  = $r.lcm.ConfigurationMode
    $prevReboot  = $r.lcm.RebootNodeIfNeeded
    $prevCert    = if ($CertificateID) { $CertificateID } else { $r.lcm.CertificateID }
    $certLine = ''
    if ($prevCert) { $certLine = "CertificateID = '$prevCert'" }
    try {
        Save-OriginalLcm
        $dir = Join-Path $env:TEMP "dsc-agent-spike-$([guid]::NewGuid().ToString('N'))"
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $scriptPath = Join-Path $dir 'neutralise.ps1'
        $cfgText = @"
Configuration NeutraliseSpike {
    Node localhost {
        LocalConfigurationManager {
            RefreshMode = 'Push'
            ConfigurationMode = 'ApplyOnly'
            RebootNodeIfNeeded = `$false
            $certLine
        }
    }
}
"@
        Set-Content -Path $scriptPath -Value $cfgText -Encoding UTF8
        # Dot-source to define the Configuration, then compile the .mof.
        . $scriptPath
        NeutraliseSpike -OutputPath $dir
        Add-LcmChange
        Set-DscLocalConfigurationManager -Path $dir -Force -Verbose
        Start-Sleep -Seconds 2
        $after = Get-DscLocalConfigurationManager
        $r.lcm_neutral_probe = [ordered]@{
            before_refresh_mode     = $prevRefresh
            after_refresh_mode      = $after.RefreshMode
            before_config_mode      = $prevConfig
            after_config_mode       = $after.ConfigurationMode
            before_reboot_needed    = $prevReboot
            after_reboot_needed     = $after.RebootNodeIfNeeded
            certificate_id_used     = $prevCert
            lcm_version             = $after.LCMVersion
            restored                = $false
        }
        Write-Probe $r 'V-031 lcm-neutralise' 'Neutralise meta-configuration applied and LCM settings captured' 'ok'
    } catch {
        $r.notes.Add("LCM neutralise probe failed: $($_.Exception.Message)")
        Write-Probe $r 'V-031 lcm-neutralise' "LCM neutralise probe failed: $($_.Exception.Message)" 'fail'
    } finally {
        # Best-effort restore of the original LCM settings.
        try {
            # Set-DscLocalConfigurationManager has no parameter for a single setting: the
            # original values go through a meta-configuration.
            if (-not $script:lcmChanged) { throw 'the settings were not changed, there is nothing to restore' }
            Restore-OriginalLcm
            $r.lcm_neutral_probe.restored = $true
            Write-Probe $r 'V-032 lcm-restore' 'Original LCM settings restored' 'ok'
        } catch {
            $r.notes.Add("LCM restore failed: $($_.Exception.Message)")
            Write-Probe $r 'V-032 lcm-restore' "LCM restore failed: $($_.Exception.Message)" 'fail'
        }
        Remove-Item -Path $dir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# --- MOF target file name (V-030): report the convention and the LCM's own copy ---
try {
    $c = Get-ChildItem "$env:windir\System32\Configuration\*.mof" -ErrorAction SilentlyContinue
    $r.mof_target_name = [ordered]@{
        lcm_configuration_dir = "$env:windir\System32\Configuration"
        current_mof_present   = (Test-Path "$env:windir\System32\Configuration\Current.mof")
        previous_mof_present  = (Test-Path "$env:windir\System32\Configuration\Previous.mof")
        note                  = 'The exact file name Start-DscConfiguration -Path needs is confirmed by applying a MOF (V-030, lab).'
    }
    Write-Probe $r 'V-030 mof-target-name' 'LCM configuration directory inspected (file name still lab-confirmed)' 'ok'
} catch {
    $r.notes.Add("MOF path probe failed: $($_.Exception.Message)")
    Write-Probe $r 'V-030 mof-target-name' "MOF path probe failed: $($_.Exception.Message)" 'fail'
}

# ---------------------------------------------------------------------------
# Steps S01 to S13. Each block returns an object: the raw facts, never a verdict.
# ---------------------------------------------------------------------------
$Steps = @{}

$Steps['S01'] = @{ Title = 'LCM settings and versions'; Mutates = $false; Run = {
    $lcm = Get-DscLocalConfigurationManager -ErrorAction Stop 3>$null
    [ordered]@{
        os_version = [string][Environment]::OSVersion
        build_number = [string](Get-CimInstance Win32_OperatingSystem).BuildNumber
        version_properties = @($lcm.PSObject.Properties | Where-Object { $_.Name -like '*Version*' } | ForEach-Object { "$($_.Name)=$($_.Value)" })
        lcm = ConvertTo-SafeText ($lcm | ConvertTo-Json -Depth 4 -Compress 3>$null) 6500
    }
} }

$Steps['S02'] = @{ Title = 'Certificate with a non-exportable CSP key'; Mutates = $true; Run = {
    $cert = Get-SpikeCertificate
    $f = Get-KeyFact $cert
    $pfx = Join-Path (New-SpikeDir 'pfx') 'export.pfx'
    $f.export = 'no exception'
    try {
        $password = ConvertTo-SecureString ([guid]::NewGuid().ToString('N')) -AsPlainText -Force
        Export-PfxCertificate -Cert $cert -FilePath $pfx -Password $password -ErrorAction Stop | Out-Null
    } catch { $f.export = ConvertTo-SafeText $_.Exception.Message 800 }
    $f.export_file_exists = Test-Path -LiteralPath $pfx
    if ($f.export_file_exists) { Remove-Item -LiteralPath $pfx -Force }
    $f
} }

$SignText = @'
$res = [ordered]@{ identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name }
$bytes = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$cert = Get-Item -LiteralPath ('Cert:\LocalMachine\My\' + $p.Thumbprint)
$ext = [Security.Cryptography.X509Certificates.RSACertificateExtensions]
$sha = [Security.Cryptography.HashAlgorithmName]::SHA256
$pkcs1 = [Security.Cryptography.RSASignaturePadding]::Pkcs1
$pss = [Security.Cryptography.RSASignaturePadding]::Pss
$public = $ext::GetRSAPublicKey($cert)
$a = [ordered]@{}
try {
    $key = $ext::GetRSAPrivateKey($cert)
    $a.type = $key.GetType().FullName
    $sig = $key.SignData($bytes, $sha, $pkcs1)
    $a.signature_bytes = $sig.Length
    $a.verified = $public.VerifyData($bytes, $sig, $sha, $pkcs1)
} catch { $a.exception = $_.Exception.Message }
$res.a_GetRSAPrivateKey_Pkcs1 = $a
$b = [ordered]@{}
try {
    $csp = $cert.PrivateKey
    $b.type = $csp.GetType().FullName
    $sig = $csp.SignData($bytes, 'SHA256')
    $b.signature_bytes = $sig.Length
    $b.verified = $public.VerifyData($bytes, $sig, $sha, $pkcs1)
} catch { $b.exception = $_.Exception.Message }
$res.b_PrivateKey_SHA256 = $b
$c = [ordered]@{}
try {
    $key = $ext::GetRSAPrivateKey($cert)
    $sig = $key.SignData($bytes, $sha, $pss)
    $c.signature_bytes = $sig.Length
    $c.verified = $public.VerifyData($bytes, $sig, $sha, $pss)
} catch { $c.exception = $_.Exception.Message }
$res.c_GetRSAPrivateKey_Pss = $c
Complete-Spike $res
'@
$Steps['S03'] = @{ Title = 'Signature with the certificate, as SYSTEM and as administrator'; Mutates = $true; Run = {
    $arguments = @{ Thumbprint = (Get-SpikeCertificate).Thumbprint }
    [ordered]@{
        system = Invoke-SpikeScript -Name 's03' -Text $SignText -Parameters $arguments -AsSystem
        administrator = Invoke-SpikeScript -Name 's03' -Text $SignText -Parameters $arguments
    }
} }

$Steps['S04'] = @{ Title = 'TLS handshake with the client certificate'; Mutates = $false; Run = {
    if (-not $ServerUrl) { Stop-Step 'no -ServerUrl' }
    $uri = [Uri]$ServerUrl
    if ($uri.Scheme -ne 'https') { throw '-ServerUrl must start with https://' }
    $cert = $script:spikeCert
    if (-not $cert) {
        $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq $SpikeSubject } | Select-Object -First 1
    }
    if (-not $cert) { Stop-Step "no certificate ${SpikeSubject}: run S02 in the same invocation" }
    $out = [ordered]@{
        note = 'A server that does not ask for a client certificate accepts the handshake anyway: local_certificate is the evidence, not the success.'
    }
    $cases = [ordered]@{ tls12 = 3072; tls13_allowed = (12288 -bor 3072) }
    foreach ($name in @($cases.Keys)) {
        $f = [ordered]@{}; $tcp = $null; $ssl = $null
        try {
            $tcp = New-Object Net.Sockets.TcpClient
            $tcp.Connect($uri.Host, $uri.Port)
            # The server certificate is checked by Windows as usual: a refusal is a result.
            $ssl = New-Object Net.Security.SslStream($tcp.GetStream(), $false)
            $list = New-Object Security.Cryptography.X509Certificates.X509CertificateCollection
            [void]$list.Add($cert)
            $protocols = [Enum]::ToObject([Security.Authentication.SslProtocols], $cases[$name])
            $ssl.AuthenticateAsClient($uri.Host, $list, $protocols, $false)
            $f.protocol = [string]$ssl.SslProtocol; $f.cipher = [string]$ssl.CipherAlgorithm
            $f.local_certificate = ($null -ne $ssl.LocalCertificate); $f.remote_subject = [string]$ssl.RemoteCertificate.Subject
        } catch {
            $e = $_.Exception
            while ($e.InnerException) { $e = $e.InnerException }
            $f.exception = ConvertTo-SafeText ($_.Exception.Message + ' / ' + $e.Message) 800
        } finally {
            if ($ssl) { $ssl.Dispose() }
            if ($tcp) { $tcp.Close() }
        }
        $out[$name] = $f
    }
    $out
} }

$Steps['S05'] = @{ Title = 'Neutral LCM settings'; Mutates = $true; Run = {
    $before = Get-LcmSummary
    $since = Get-Date
    Set-NeutralLcm
    $script:neutralSince = $since
    [ordered]@{ before = $before; after = (Get-LcmSummary) }
} }

$Steps['S06'] = @{ Title = 'What the neutral LCM does by itself'; Mutates = $false; Run = {
    if ($WaitMinutes -le 0) { Stop-Step 'no -WaitMinutes' }
    if (-not $script:neutralSince) { Stop-Step 'S05 did not run in this invocation' }
    Wait-Minute $WaitMinutes 'S06'
    [ordered]@{ waited_minutes = $WaitMinutes; lcm = (Get-LcmSummary); events = (Get-DscEvent $script:neutralSince) }
} }

$Steps['S07'] = @{ Title = 'MOF file name for Start-DscConfiguration -Path'; Mutates = $true; Run = {
    Save-OriginalLcm
    Initialize-SpikeDir
    $target = Join-Path $SpikeData 's07.txt'
    $computer = $env:COMPUTERNAME
    $out = [ordered]@{ computername = $computer; hostname = [Net.Dns]::GetHostName() }
    $cases = @(
        @{ Id = 'a'; Node = 'localhost'; File = 'localhost' },
        @{ Id = 'b'; Node = $computer; File = $computer },
        @{ Id = 'c'; Node = 'OTHER-NODE-NAME'; File = 'localhost' },
        @{ Id = 'd'; Node = 'OTHER-NODE-NAME'; File = $computer },
        @{ Id = 'e'; Node = 'localhost'; File = 'localhost'; PathIsFile = $true })
    foreach ($c in $cases) {
        $dir = New-SpikeDir "s07-$($c.Id)"
        Invoke-DscCompile $FileConfigText $dir @{ Target = $c.Node; Path = $target; Contents = 's07' }
        if ($c.Node -ne $c.File) { Rename-Item -LiteralPath (Join-Path $dir "$($c.Node).mof") -NewName "$($c.File).mof" }
        if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Force }
        $path = $dir
        if ($c.PathIsFile) { $path = Join-Path $dir "$($c.File).mof" }
        $f = Start-SpikeDsc $path
        $out[$c.Id] = [ordered]@{
            node_in_mof = $c.Node; file = "$($c.File).mof"; path_is_file = [bool]$c.PathIsFile
            applied = (Test-Path -LiteralPath $target); status = (Get-RunSummary); exception = $f.exception; output = $f.output
        }
    }
    $out
} }

$ModuleText = @'
$res = [ordered]@{ identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name; psmodulepath = $env:PSModulePath }
$res.list = @(Get-Module -ListAvailable DscAgentSpikeModule | ForEach-Object { "$($_.Name) $($_.Version) $($_.Path)" })
try {
    Import-Module DscAgentSpikeModule -ErrorAction Stop
    $res.value = [string](Get-SpikeValue)
} catch { $res.exception = $_.Exception.Message }
Complete-Spike $res
'@
$Steps['S08'] = @{ Title = 'Module path seen by SYSTEM'; Mutates = $true; Run = {
    if (Test-Path -LiteralPath $ModuleDir) { throw "$ModuleDir already exists" }
    $v = Join-Path $ModuleDir '1.0.0'
    $script:module = $true
    Add-Created "directory $ModuleDir"
    New-Item -ItemType Directory -Path $v -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $v 'DscAgentSpikeModule.psm1') -Encoding ASCII -Value "function Get-SpikeValue { 'spike' }`nExport-ModuleMember -Function Get-SpikeValue"
    Set-Content -LiteralPath (Join-Path $v 'DscAgentSpikeModule.psd1') -Encoding ASCII -Value "@{ ModuleVersion = '1.0.0'; RootModule = 'DscAgentSpikeModule.psm1'; GUID = '0d5cda1c-6f0e-4a3e-9a5e-6f6b6f2f7a11'; FunctionsToExport = @('Get-SpikeValue') }"
    Invoke-SpikeScript -Name 's08' -Text $ModuleText -Parameters @{} -AsSystem
} }

$Steps['S09'] = @{ Title = 'Proxy settings of the machine'; Mutates = $false; Run = {
    $vars = [ordered]@{}
    foreach ($n in 'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'ALL_PROXY') {
        foreach ($scope in 'Machine', 'User') {
            $vars["$n ($scope)"] = ConvertTo-SafeText ([string][Environment]::GetEnvironmentVariable($n, $scope)) 300
        }
    }
    [ordered]@{
        winhttp = Invoke-Native 'netsh.exe' 'winhttp show proxy'
        system_user = Invoke-Native 'reg.exe' 'query "HKU\.DEFAULT\Software\Microsoft\Windows\CurrentVersion\Internet Settings"'
        machine = Invoke-Native 'reg.exe' 'query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings"'
        environment = $vars
    }
} }

$Steps['S10'] = @{ Title = 'Restore of the LCM settings'; Mutates = $true; Run = {
    Save-OriginalLcm
    Restore-OriginalLcm
    $after = ConvertTo-LcmModel (Get-DscLocalConfigurationManager -ErrorAction Stop 3>$null)
    $rows = foreach ($field in $script:original.PSObject.Properties) {
        $b = ConvertTo-Json -Compress -Depth 4 -InputObject $field.Value
        $a = ConvertTo-Json -Compress -Depth 4 -InputObject $after.($field.Name)
        [ordered]@{ name = $field.Name; before = $b; after = $a; equal = ($a -eq $b) }
    }
    [ordered]@{ comparison = @($rows) }
} }

$Steps['S11'] = @{ Title = 'Certificate made by the script of the agent'; Mutates = $true; Run = {
    $file = Get-AgentScript 'new-agent-certificate'
    $c = Invoke-Native 'powershell.exe' ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $file + '"')
    if ($c.exit_code -ne 0) { throw "new-agent-certificate.ps1: $($c.stderr)" }
    $thumb = [string](ConvertFrom-Json -InputObject $c.stdout).Thumbprint
    if ($thumb -notmatch '^[0-9A-Fa-f]{40}$') { throw 'new-agent-certificate.ps1 gave no thumbprint' }
    Add-SpikeCertificate $thumb
    $cert = Get-Item -LiteralPath "Cert:\LocalMachine\My\$thumb"
    $f = Get-KeyFact $cert
    try {
        $clear = [guid]::NewGuid().ToString('N')
        $cms = Protect-CmsMessage -To $cert -Content $clear -ErrorAction Stop
        $f.decryption_returns_the_text = ((Unprotect-CmsMessage -Content $cms -ErrorAction Stop) -eq $clear)
    } catch { $f.decryption_exception = ConvertTo-SafeText $_.Exception.Message 800 }
    $f
} }

# Runs each command line like psrun does.
$RunText = @'
$list = @()
foreach ($run in $p.Runs) {
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = 'powershell.exe'
    $psi.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' + $run.Command
    $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
    $x = [Diagnostics.Process]::Start($psi)
    $o = $x.StandardOutput.ReadToEndAsync(); $e = $x.StandardError.ReadToEndAsync()
    $x.WaitForExit()
    $list += [ordered]@{ name = $run.Name; exit_code = $x.ExitCode; stdout = $o.Result; stderr = $e.Result }
}
Complete-Spike ([ordered]@{ identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name; runs = $list })
'@
$Steps['S12'] = @{ Title = 'The scripts of the agent, as SYSTEM'; Mutates = $true; Run = {
    $scripts = @{}
    foreach ($n in 'get-lcm-settings', 'set-lcm-agent-mode', 'apply', 'report', 'test-state', 'restore-lcm-mode') { $scripts[$n] = Get-AgentScript $n }
    Save-OriginalLcm
    Initialize-SpikeDir
    $o = $script:original
    # The settings file has the format that get-lcm-settings.ps1 prints.
    $settings = [ordered]@{
        RefreshMode = $o.RefreshMode; ConfigurationMode = $o.ConfigurationMode
        RefreshIntervalMinutes = $o.RefreshFrequencyMins; ConsistencyIntervalMinutes = $o.ConfigurationModeFrequencyMins
        RebootNodeIfNeeded = $o.RebootNodeIfNeeded; ActionAfterReboot = $o.ActionAfterReboot
        AllowModuleOverwrite = $o.AllowModuleOverwrite; StatusRetentionTimeInDays = $script:originalRetention
        CertificateID = $o.CertificateID; ConfigurationID = $script:originalConfigurationID
        DownloadManagers = $o.DownloadManagers; ModuleManagers = $o.ModuleManagers; ReportManagers = $o.ReportManagers
    }
    $file = Join-Path $SpikeData 'lcm-settings.json'
    [IO.File]::WriteAllText($file, (ConvertTo-Json -Depth 5 -InputObject $settings))
    $good = Join-Path $SpikeData 'run-good'; $bad = Join-Path $SpikeData 'run-bad'
    foreach ($d in $good, $bad) { New-Item -ItemType Directory -Path $d | Out-Null }
    Invoke-DscCompile $FileConfigText $good @{ Target = $env:COMPUTERNAME; Path = (Join-Path $SpikeData 's12.txt'); Contents = 's12' }
    Invoke-DscCompile $FailConfigText $bad @{ Target = $env:COMPUTERNAME; Set = (Get-FailingScript '') }
    $neutral = "-WorkDir `"$SpikeData`""
    if ($o.CertificateID) { $neutral += " -CertificateID $($o.CertificateID)" }
    $plan = @(
        @('get-lcm-settings', ''), @('set-lcm-agent-mode', $neutral),
        @('apply', "-RunDir `"$good`" -Force"), @('report', '-Json'), @('test-state', '-Json'),
        @('apply', "-RunDir `"$bad`" -Force"), @('report', '-Json'), @('test-state', '-Json'),
        @('restore-lcm-mode', "-WorkDir `"$SpikeData`" -SettingsFile `"$file`""))
    $runs = @(foreach ($x in $plan) { @{ Name = $x[0]; Command = ('"' + $scripts[$x[0]] + '" ' + $x[1]) } })
    Add-LcmChange
    Add-SpikeDocument
    $res = Invoke-SpikeScript -Name 's12' -Text $RunText -Parameters @{ Runs = $runs } -AsSystem -TimeoutSeconds 1200
    [ordered]@{
        identity = $res.identity
        runs = @($res.runs | ForEach-Object {
            # The settings have the managers at the end; the total stays under the limit.
            $max = 450
            if ($_.name -eq 'get-lcm-settings') { $max = 2000 }
            [ordered]@{ name = $_.name; exit_code = $_.exit_code; stdout = (ConvertTo-SafeText $_.stdout $max); stderr = (ConvertTo-SafeText $_.stderr 200) }
        })
        lcm_after = Get-LcmSummary
    }
} }

$Steps['S13'] = @{ Title = 'The neutral LCM after a failed apply'; Mutates = $true; Run = {
    Set-NeutralLcm
    $out = [ordered]@{ neutral = (Get-LcmSummary) }
    $log = Join-Path $SpikeData 's13.txt'
    $dir = New-SpikeDir 's13'
    Invoke-DscCompile $FailConfigText $dir @{ Target = 'localhost'; Set = (Get-FailingScript $log) }
    $since = Get-Date
    $minutes = [Math]::Max(20, $WaitMinutes)
    # More than one line in the file: the LCM tried again by itself (V-049).
    $facts = {
        $lcm = Get-DscLocalConfigurationManager -ErrorAction Stop 3>$null
        $lines = @(if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log | ForEach-Object { [string]$_ } })
        [ordered]@{
            at = (Get-Date).ToString('o'); lines = $lines.Count; file = @($lines | Select-Object -First 10 | ForEach-Object { ConvertTo-SafeText $_ 60 })
            lcm_state = [string]$lcm.LCMState; lcm_state_detail = (ConvertTo-SafeText ([string]$lcm.LCMStateDetail) 200)
        }
    }
    $out.apply = Start-SpikeDsc $dir
    $out.after_apply = & $facts
    Wait-Minute $minutes 'S13, pending configuration'
    $out.after_wait = & $facts
    $events = Get-DscEvent $since
    Remove-DscConfigurationDocument -Stage Pending -Force -ErrorAction Stop 3>$null
    $since = Get-Date
    Wait-Minute $minutes 'S13, no pending configuration'
    $out.after_remove_and_wait = & $facts
    $out.events_after_apply = $events
    $out.events_after_remove = Get-DscEvent $since
    $out
} }

# Cleanup, whatever happened: the LCM first, it may still name the certificate.
function Clear-Spike {
    $actions = [ordered]@{
        'the LCM is NOT restored' = { if ($script:lcmChanged) { Restore-OriginalLcm } }
        'the DSC documents are not removed' = { Remove-SpikeDocument }
        'a certificate is not removed' = {
            foreach ($t in $script:certs) {
                Remove-Item -LiteralPath "Cert:\LocalMachine\My\$t" -DeleteKey -Force -ErrorAction Stop
                Add-Removed "certificate $t"
            }
        }
        'the module is not removed' = {
            if (-not $script:module) { return }
            Remove-Item -LiteralPath $ModuleDir -Recurse -Force -ErrorAction Stop
            Add-Removed "directory $ModuleDir"
        }
        'a work directory is not removed' = {
            foreach ($d in $SpikeTemp, $SpikeData) {
                if (-not $r.created.Contains("directory $d")) { continue }
                Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction Stop
                Add-Removed "directory $d"
            }
        }
    }
    foreach ($a in @($actions.Keys)) {
        try { & $actions[$a] } catch { $r.notes.Add((ConvertTo-SafeText "${a}: $($_.Exception.Message)" 800)) }
    }
    $left = New-Object 'System.Collections.Generic.List[string]' (, [string[]]@($r.created))
    foreach ($x in $r.removed) { [void]$left.Remove($x) }
    if ($left.Count -gt 0 -or $r.created.Count -ne $r.removed.Count) {
        $r.notes.Add('created and removed do not match, still there: ' + ($left -join '; '))
    }
}

function Invoke-Step([string]$Id) {
    $ErrorActionPreference = 'Stop'
    $def = $Steps[$Id]
    $started = Get-Date
    $row = [ordered]@{
        id = $Id; title = $def.Title; mutates = $def.Mutates; ok = $false; skipped = $false; reason = ''
        started_utc = $started.ToUniversalTime().ToString('o'); duration_ms = 0
        os_build = [string][Environment]::OSVersion.Version; ps_version = [string]$PSVersionTable.PSVersion
        raw_output = ''; error = ''
    }
    if ($def.Mutates -and -not $Mutate) {
        $row.skipped = $true; $row.reason = 'requires -Mutate'
    } else {
        Write-Host "$Id $($def.Title)"
        try {
            $value = & $def.Run
            $row.raw_output = ConvertTo-SafeText (ConvertTo-Json -Depth 7 -Compress -InputObject $value)
            $row.ok = $true
        } catch [OperationCanceledException] {
            $row.skipped = $true; $row.reason = ConvertTo-SafeText $_.Exception.Message 500
        } catch {
            $row.error = ConvertTo-SafeText $_.Exception.Message
        }
    }
    $row.duration_ms = [int]((Get-Date) - $started).TotalMilliseconds
    $r.steps.Add($row)
}

$order = 'S01', 'S02', 'S03', 'S04', 'S05', 'S06', 'S07', 'S08', 'S09', 'S11', 'S12', 'S13', 'S10'
if ($All) { $wanted = $order }
try {
    foreach ($id in $order) {
        if ($wanted -notcontains $id) { continue }
        Invoke-Step $id
        Save-Result   # a machine that dies in a step keeps the previous results
    }
} finally {
    Clear-Spike
    Save-Result
}
Write-Host "Wrote $ResultsPath"
