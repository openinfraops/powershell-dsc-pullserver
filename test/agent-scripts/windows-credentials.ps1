# windows-credentials.ps1 - a MOF with an encrypted password, on a real Windows.
#
#   powershell -ExecutionPolicy Bypass -File windows-credentials.ps1 -Binary .\dsc-agent.exe
#
# dsc-agent puts its certificate in the Windows store and gives it to the LCM. A
# configuration is encrypted with it, like on the server, and the real LCM applies it.
# The resource writes the password it received. For a disposable machine (CI): it changes
# the LCM, and puts it back. ASCII only.
param([Parameter(Mandatory = $true)][string]$Binary)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$exe = (Resolve-Path -LiteralPath $Binary).ProviderPath
$root = Join-Path $env:TEMP ('dsc-agent-credentials-' + [guid]::NewGuid().ToString('N'))
$module = 'C:\Program Files\WindowsPowerShell\Modules\DscAgentCredentialTest'
$config = Join-Path $root 'config.json'
$seen = Join-Path $root 'seen.txt'

function Assert([bool]$condition, [string]$message) { if (-not $condition) { throw $message } }
function Invoke-Agent([string[]]$arguments) {
    # Windows PowerShell turns the stderr of a program into errors.
    $ErrorActionPreference = 'Continue'
    & $exe --config $config @arguments 2>&1 | ForEach-Object { Write-Host "  $_" }
    Assert ($LASTEXITCODE -eq 0) "dsc-agent $($arguments -join ' '): exit code $LASTEXITCODE"
}

New-Item -ItemType Directory -Path $root | Out-Null
[IO.File]::WriteAllText($config, '{"server_url":"https://dsc.example:8080"}')
$resource = Join-Path $module '1.0.0\DSCResources\CredentialTest'
New-Item -ItemType Directory -Path $resource -Force | Out-Null
Set-Content -LiteralPath (Join-Path $module '1.0.0\DscAgentCredentialTest.psd1') -Encoding ASCII -Value "@{ ModuleVersion = '1.0.0'; GUID = '5f0a3c1e-7d52-4a53-9d5c-2f1f6f1f9b10' }"
Set-Content -LiteralPath (Join-Path $resource 'CredentialTest.schema.mof') -Encoding ASCII -Value @'
[ClassVersion("1.0.0"), FriendlyName("CredentialTest")]
class CredentialTest : OMI_BaseResource
{
    [Key] String Path;
    [Write, EmbeddedInstance("MSFT_Credential")] String Credential;
};
'@
Set-Content -LiteralPath (Join-Path $resource 'CredentialTest.psm1') -Encoding ASCII -Value @'
function Get-TargetResource { param([Parameter(Mandatory = $true)][string]$Path, [PSCredential]$Credential) return @{ Path = $Path } }
function Test-TargetResource { param([Parameter(Mandatory = $true)][string]$Path, [PSCredential]$Credential) return (Test-Path -LiteralPath $Path) }
function Set-TargetResource {
    param([Parameter(Mandatory = $true)][string]$Path, [PSCredential]$Credential)
    [IO.File]::WriteAllText($Path, $Credential.UserName + '|' + $Credential.GetNetworkCredential().Password)
}
Export-ModuleMember -Function *-TargetResource
'@

$before = Get-DscLocalConfigurationManager
$thumb = ''
try {
    Write-Host '1. the certificate goes to the Windows store'
    Invoke-Agent @('cert', 'install')
    Invoke-Agent @('cert', 'install') # again: nothing changes
    $thumb = (ConvertFrom-Json -InputObject ([IO.File]::ReadAllText((Join-Path $root 'state.json')))).windows_cert
    $cert = Get-Item -LiteralPath "Cert:\LocalMachine\My\$thumb"
    Assert $cert.HasPrivateKey 'no private key'
    Assert (-not $cert.PrivateKey.CspKeyContainerInfo.Exportable) 'the key is exportable'
    Assert (@(Get-ChildItem -LiteralPath (Join-Path $root 'scripts') -Filter 'cert-*').Count -eq 0) 'the import file was left'

    Write-Host '2. the LCM uses it'
    Invoke-Agent @('lcm', 'neutralise')
    $lcm = Get-DscLocalConfigurationManager
    Assert ($lcm.CertificateID -eq $thumb) "CertificateID: $($lcm.CertificateID)"

    Write-Host '3. the checks that the server makes before it encrypts'
    $cer = Join-Path $root 'node.cer'
    [IO.File]::WriteAllBytes($cer, $cert.RawData)
    $compiler = Join-Path $PSScriptRoot '..\..\powershell\DSCConfigurationRepo\scripts\Compile-Configurations.ps1'
    $ast = [Management.Automation.Language.Parser]::ParseFile((Resolve-Path $compiler).ProviderPath, [ref]$null, [ref]$null)
    $check = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-CertificateForDSCEncryption' }, $true)
    . ([scriptblock]::Create($check.Extent.Text))
    Assert (Test-CertificateForDSCEncryption -CertificateFile $cer) 'the server refuses to encrypt with this certificate'

    Write-Host '4. the LCM applies an encrypted password'
    $password = 'S3cret-' + [guid]::NewGuid().ToString('N')
    $credential = New-Object PSCredential('demo', (ConvertTo-SecureString $password -AsPlainText -Force))
    # Compiled as text: "Import-DscResource" is resolved when a file is parsed.
    . ([scriptblock]::Create(@'
Configuration CredentialTestConfig {
    param([PSCredential]$Credential, [string]$Path)
    Import-DscResource -ModuleName DscAgentCredentialTest -ModuleVersion 1.0.0
    Node $AllNodes.NodeName { CredentialTest Probe { Path = $Path; Credential = $Credential } }
}
'@))
    $mof = Join-Path $root 'mof'
    $data = @{ AllNodes = @(@{ NodeName = 'localhost'; CertificateFile = $cer }) }
    CredentialTestConfig -Credential $credential -Path $seen -OutputPath $mof -ConfigurationData $data | Out-Null
    $text = [IO.File]::ReadAllText((Join-Path $mof 'localhost.mof'))
    Assert ($text -like '*BEGIN CMS*' -and $text -notlike "*$password*") 'the password is not encrypted in the MOF'
    # Kept for the test of the agent that reads the recipient of the MOF.
    if ($env:DSC_AGENT_MOF_OUT) {
        Copy-Item -LiteralPath (Join-Path $mof 'localhost.mof') -Destination $env:DSC_AGENT_MOF_OUT
        [IO.File]::WriteAllText("$env:DSC_AGENT_MOF_OUT.serial", $cert.SerialNumber)
    }
    Start-DscConfiguration -Path $mof -Wait -Force
    Assert (Test-Path -LiteralPath $seen) 'the resource did not run'
    Assert ([IO.File]::ReadAllText($seen) -eq "demo|$password") 'the resource received another password'
    Assert ([bool](Test-DscConfiguration -Detailed).InDesiredState) 'the LCM cannot test the configuration it applied'

    Write-Host '5. the same password encrypted by PowerShell 7, that the server uses by default'
    # PowerShell 7 protects the key with RSA-OAEP. The block replaces the one of the MOF.
    $env:DSC_TEST_PASSWORD = $password
    $block = @(& pwsh.exe -NoProfile -Command "Protect-CmsMessage -To '$cer' -Content `$env:DSC_TEST_PASSWORD") -join "`n"
    $env:DSC_TEST_PASSWORD = $null
    Assert ($block -like '*BEGIN CMS*') "pwsh did not encrypt: $block"
    foreach ($b in @(@('Windows PowerShell', [regex]::Match($text, '(?s)-----BEGIN CMS.*?END CMS-----').Value.Replace('\n', "`n").Replace('\r', '')), @('PowerShell 7', $block))) {
        $cms = New-Object Security.Cryptography.Pkcs.EnvelopedCms
        $cms.Decode([Convert]::FromBase64String(($b[1] -replace '-----[A-Z ]+-----', '' -replace '\s', '')))
        Write-Host "  $($b[0]): key $($cms.RecipientInfos[0].KeyEncryptionAlgorithm.Oid.Value), content $($cms.ContentEncryptionAlgorithm.Oid.Value)"
        $last = $cms.RecipientInfos[0].KeyEncryptionAlgorithm.Oid.Value
    }
    Assert ($last -eq '1.2.840.113549.1.1.7') "not RSA-OAEP: $last"
    $oaep = Join-Path $root 'mof-oaep'
    New-Item -ItemType Directory -Path $oaep | Out-Null
    $new = [regex]::Replace($text, '(?s)-----BEGIN CMS.*?END CMS-----', [Text.RegularExpressions.MatchEvaluator] { ($block -replace "`r", '').Trim().Replace("`n", '\n') })
    [IO.File]::WriteAllText((Join-Path $oaep 'localhost.mof'), $new, [Text.Encoding]::Unicode)
    Remove-Item -LiteralPath $seen
    Start-DscConfiguration -Path $oaep -Wait -Force
    Assert (Test-Path -LiteralPath $seen) 'the resource did not run'
    Assert ([IO.File]::ReadAllText($seen) -eq "demo|$password") 'the resource received another password'
    if ($env:DSC_AGENT_MOF_OUT) { Copy-Item -LiteralPath (Join-Path $oaep 'localhost.mof') -Destination $env:DSC_AGENT_MOF_OUT -Force }

    Write-Host '6. the LCM gets its own settings back, and the certificate goes away'
    Invoke-Agent @('lcm', 'restore')
    Assert ([string](Get-DscLocalConfigurationManager).CertificateID -eq [string]$before.CertificateID) 'CertificateID was not restored'
    $script = Join-Path $PSScriptRoot '..\..\internal\agent\scripts\agent-certificate.ps1'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script -Remove $thumb
    Assert ($LASTEXITCODE -eq 0) 'the certificate could not be removed'
    Assert (-not (Test-Path -LiteralPath "Cert:\LocalMachine\My\$thumb")) 'the certificate is still there'
} finally {
    foreach ($stage in 'Current', 'Pending', 'Previous') { Remove-DscConfigurationDocument -Stage $stage -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $root, $module -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host 'windows-credentials: OK'
exit 0
