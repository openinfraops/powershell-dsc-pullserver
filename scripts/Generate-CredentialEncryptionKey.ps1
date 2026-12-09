<#
.SYNOPSIS
    Generates the dsc_pullserver.credential_encryption_key and writes it into config.json.

.DESCRIPTION
    Generates a cryptographically secure 256-bit (32-byte) key and stores it under
    dsc_pullserver in config.json. The application uses this key to encrypt the
    configuration-repository Git credential (repository_password) at rest, so it is
    never stored in plaintext in the database, backups or exports. The key is held
    in config.json (outside the database): keep that file out of source control and
    restrict its permissions.

    If dsc_pullserver.credential_encryption_key is already present in config.json the
    script refuses to run, to avoid silently overwriting an existing key. To rotate
    the key, change it in config.json and use the server's 'rotate-credential-key'
    subcommand (do not simply overwrite the key in place, which would make the
    already-encrypted credentials unreadable).

.PARAMETER ConfigPath
    Path to config.json. Default is "config.json" (relative to the current
    directory). Use -ConfigPath to point at an absolute/other location.

.EXAMPLE
    .\scripts\Generate-CredentialEncryptionKey.ps1

.EXAMPLE
    .\scripts\Generate-CredentialEncryptionKey.ps1 -ConfigPath "$env:ProgramData\DSC\config.json"

.NOTES
    The key is a random 32-byte value encoded URL-safe base64 (no padding). It is
    only ever needed at the application layer; the server refuses to start with a
    repository credential configured unless this key is set.
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = "config.json"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $ConfigPath)) {
    throw "Config file not found: $ConfigPath. Create config.json before generating the key."
}

$json = Get-Content -Raw -LiteralPath $ConfigPath | ConvertFrom-Json

if (-not ($json.PSObject.Properties.Name -contains "dsc_pullserver")) {
    throw "config.json does not contain a 'dsc_pullserver' section. Cannot add the key."
}

$keyProp = $json.dsc_pullserver.PSObject.Properties["credential_encryption_key"]
if ($null -ne $keyProp) {
    throw "dsc_pullserver.credential_encryption_key is already set in $ConfigPath. Refusing to overwrite it. To rotate the key, update the value in config.json and run the server's 'rotate-credential-key' subcommand."
}

# 32 random bytes -> 256-bit AES key, encoded URL-safe base64 (no padding).
$bytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try {
    $rng.GetBytes($bytes)
} finally {
    if ($null -ne $rng) { $rng.Dispose() }
}
$key = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')

$json.dsc_pullserver | Add-Member -MemberType NoteProperty -Name "credential_encryption_key" -Value $key -Force

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($ConfigPath, ($json | ConvertTo-Json -Depth 100), $utf8NoBom)

Write-Host ""
Write-Host "Generated a new dsc_pullserver.credential_encryption_key and updated $ConfigPath."
Write-Host "  Key (url-safe base64): $key"
Write-Host ""
Write-Host "The server uses this key to encrypt the configuration repository Git credential at rest."
Write-Host "Keep config.json out of source control (it is gitignored) and restrict its permissions."
Write-Host ""
Write-Host "To rotate this key later, put a new value in config.json then run:"
Write-Host "  <exe> rotate-credential-key -old-credential-key <current-key>"
Write-Host ""
