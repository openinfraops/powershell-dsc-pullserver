<#
.SYNOPSIS
    Generates cryptographically secure values for the DSC Admin Console config.

.DESCRIPTION
    Generates a strong, random value for each of the two secrets required by the
    DSC Admin Console:

      - web_ui.shared_secret          JWT signing secret for the web/API
      - dsc_pullserver.registrationKey  DSC node registration key

    The values are produced with a cryptographically secure random number
    generator (System.Security.Cryptography.RandomNumberGenerator), so they are
    safe to use as-is in config.json. Do NOT use Get-Random (it is not
    cryptographically secure).

    By default the values are NOT printed to the console. To view them
    interactively, pass -PrintSecrets. Console output is captured by transcripts,
    CI runners and remote-session recorders, so an unauthorized reader of that
    output can recover the secrets; avoid it in such environments. Use
    -OutputFile to write the values to a file whose permissions are restricted
    to the current user (the secrets are never echoed to the host when
    -OutputFile is used).

.PARAMETER SharedSecretBytes
    Number of random bytes used for the shared_secret. Default is 48 bytes
    (about 384 bits). The minimum accepted value is 32 bytes (256 bits).

.PARAMETER RegistrationKeyBytes
    Number of random bytes used for the registrationKey. Default is 32 bytes
    (about 256 bits). The minimum accepted value is 32 bytes (256 bits).

.PARAMETER AsJson
    Also emit a ready-to-paste JSON block for config.json.

.PARAMETER OutputFile
    Write the generated values to the given file. The file is created with
    permissions restricted to the current user (owner-only): on Unix-like systems
    mode 0600, on Windows a non-inherited ACL granting FullControl only to the
    current user. The values are first staged in a newly created private file and
    then atomically moved/replaced into place, so broad permissions on an existing
    destination are never preserved. An existing destination that is not already
    owner-only, or a destination (or parent) that is a symlink/reparse point, is
    refused. When this parameter is supplied, the secret values are written only
    to that file and are never printed to the host.

.PARAMETER PrintSecrets
    Explicitly opt in to printing the generated secret values to the host
    (console). Secret-bearing host output is unsafe in transcripted or CI
    executions, so do not use it there. Ignored (the secrets are not printed)
    when -OutputFile is supplied.

.EXAMPLE
    .\scripts\Generate-SecureKeys.ps1

.EXAMPLE
    .\scripts\Generate-SecureKeys.ps1 -PrintSecrets

.EXAMPLE
    .\scripts\Generate-SecureKeys.ps1 -AsJson -PrintSecrets

.EXAMPLE
    .\scripts\Generate-SecureKeys.ps1 -OutputFile .\secret-keys.txt

.NOTES
    These are generated secrets. Store them in your config.json and keep them
    out of source control. The recommended minimum is 256 bits (32 bytes) per
    secret.
#>
[CmdletBinding()]
param(
    [int]$SharedSecretBytes = 48,
    [int]$RegistrationKeyBytes = 32,
    [switch]$AsJson,
    [string]$OutputFile,
    [switch]$PrintSecrets
)

$ErrorActionPreference = "Stop"

if ($SharedSecretBytes -lt 32) {
    throw "SharedSecretBytes must be at least 32 (256 bits); got $SharedSecretBytes."
}
if ($RegistrationKeyBytes -lt 32) {
    throw "RegistrationKeyBytes must be at least 32 (256 bits); got $RegistrationKeyBytes."
}

# Returns a URL-safe base64 (no padding) random string built from ByteCount bytes.
function New-RandomSecret {
    param([Parameter(Mandatory = $true)][int]$ByteCount)
    $bytes = New-Object byte[] $ByteCount
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    } finally {
        if ($null -ne $rng) { $rng.Dispose() }
    }
    $b64 = [Convert]::ToBase64String($bytes)
    return $b64.TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

# True on Windows (NTFS ACLs), false on Unix-like systems (POSIX mode 0600).
$script:IsWindowsHost = [System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT

# Returns $true when $Path (or any of its ancestor directories) is a symlink or
# reparse point. Writing secrets through such a target could redirect the output
# to an attacker-controlled readable location, so the caller must refuse it.
function Test-ReparsePoint {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($null -eq $item) { return $false }
    return (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Test-ReparsePointInPath {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (Test-ReparsePoint -Path $Path) { return $true }
    $dir = Split-Path -Parent $Path
    while ($dir) {
        if (Test-ReparsePoint -Path $dir) { return $true }
        $parent = Split-Path -Parent $dir
        if (-not $parent -or $parent -eq $dir) { break }
        $dir = $parent
    }
    return $false
}

# Applies owner-only permissions to $Path:
#   - Windows: a protected (non-inherited) DACL granting FullControl only to the
#     current user (no inherited ACEs are kept).
#   - Unix: mode 0600 (owner read/write, group/other none).
function Set-PrivateFilePermissions {
    param([Parameter(Mandatory = $true)][string]$Path)
    if ($script:IsWindowsHost) {
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $acl = New-Object System.Security.AccessControl.FileSecurity
        $acl.SetAccessRuleProtection($true, $false) # disable inheritance, drop inherited ACEs
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $identity.Name,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule)
        # Apply the DACL with the edition-appropriate .NET API. Set-Acl is avoided
        # for file ACLs: it can demand the SeSecurityPrivilege (audit privilege),
        # which a normal process does not hold. [System.IO.File]::SetAccessControl is
        # .NET Framework-only (Windows PowerShell 5.1); FileSystemAclExtensions is the
        # .NET Core (PowerShell 7) replacement.
        if ($PSVersionTable.PSEdition -eq 'Core') {
            [System.IO.FileSystemAclExtensions]::SetAccessControl([System.IO.FileInfo]$Path, $acl)
        } else {
            [System.IO.File]::SetAccessControl($Path, $acl)
        }
    } else {
        $mode = [System.IO.UnixFileMode]::UserRead -bor [System.IO.UnixFileMode]::UserWrite
        [System.IO.File]::SetUnixFileMode($Path, $mode)
    }
}

# Returns $true when $Path is readable only by the current user (owner). Used to
# decide whether an existing destination may be overwritten without preserving
# broad permissions.
function Test-PrivateFilePermissions {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    if ($script:IsWindowsHost) {
        $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        # Get-Acl works on both Windows PowerShell 5.1 and PowerShell 7; the
        # [System.IO.File]::GetAccessControl API is .NET Framework-only.
        $acl = Get-Acl -LiteralPath $Path
        foreach ($rule in $acl.Access) {
            if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
                continue
            }
            $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
            if ($sid -ne $currentSid) { return $false }
        }
        return $true
    } else {
        $mode = [System.IO.File]::GetUnixFileMode($Path)
        $others = [System.IO.UnixFileMode]::GroupRead -bor [System.IO.UnixFileMode]::GroupWrite -bor `
            [System.IO.UnixFileMode]::GroupExecute -bor [System.IO.UnixFileMode]::OtherRead -bor `
            [System.IO.UnixFileMode]::OtherWrite -bor [System.IO.UnixFileMode]::OtherExecute
        return (($mode -band $others) -eq 0)
    }
}

# Writes $Content to $Path so the resulting file carries owner-only permissions.
#
# Security properties guaranteed:
#   - The destination and every ancestor are rejected if they are (or resolve
#     through) a symlink / reparse point, so the output cannot be redirected to an
#     attacker-controlled readable target.
#   - The content is first written to a freshly created, uniquely named file in
#     the destination directory that is immediately restricted to the owner, then
#     atomically moved/replaced into place. Broad permissions inherited by an
#     existing destination are never preserved.
#   - An existing destination that is NOT already owner-only is refused rather
#     than silently overwritten.
#   - Permissions are re-applied to the final destination path as a last line of
#     defense, so the invariant holds regardless of how the OS move/replace
#     handled the source ACL.
function Write-PrivateSecretFile {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Content
    )
    if (Test-ReparsePointInPath -Path $Path) {
        throw "Refusing to write secrets through a symlink/reparse point: $Path"
    }
    if (Test-Path -LiteralPath $Path) {
        if (-not (Test-PrivateFilePermissions -Path $Path)) {
            throw "Refusing to overwrite '$Path': the existing file is not restricted to the current user. Remove it or choose a different -OutputFile path."
        }
    }
    $dir = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $dir)) {
        throw "Destination directory does not exist: $dir"
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $bytes = $utf8NoBom.GetBytes($Content)

    $tempPath = $null
    $lastError = $null
    for ($attempt = 0; $attempt -lt 10; $attempt++) {
        $candidate = Join-Path $dir (".secret-" + [System.Guid]::NewGuid().ToString("N") + ".tmp")
        $stream = $null
        try {
            $stream = [System.IO.File]::Open($candidate, [System.IO.FileMode]::CreateNew,
                [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            $tempPath = $candidate
            # Restrict the just-created file before any secret bytes are written.
            Set-PrivateFilePermissions -Path $tempPath
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush()
        } catch {
            # Keep the last failure so the final throw below is actionable rather
            # than burying the real cause behind the generic retry message.
            $lastError = $_.Exception.Message
            if ($null -ne $stream) { $stream.Dispose() }
            if ($null -ne $tempPath -and (Test-Path -LiteralPath $tempPath)) {
                Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue
                $tempPath = $null
            }
            continue
        } finally {
            if ($null -ne $stream) { $stream.Dispose() }
        }
        break
    }
    if (-not $tempPath) {
        throw "Could not create a private temporary file in '$dir' to stage the secrets. Last error: $lastError"
    }

    try {
        if (Test-Path -LiteralPath $Path) {
            # Atomically swap in the freshly created private temp file. A non-null
            # backup is required on .NET Framework (File.Replace rejects a null
            # backup path); we delete the backup afterwards. If the underlying
            # filesystem lacks the NTFS replace primitive, fall back to
            # delete+move, which still starts from the new private temp file.
            $backup = Join-Path $dir (".secret-bak-" + [System.Guid]::NewGuid().ToString("N"))
            try {
                [System.IO.File]::Replace($tempPath, $Path, $backup)
                if (Test-Path -LiteralPath $backup) {
                    Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue
                }
            } catch {
                if (Test-Path -LiteralPath $backup) {
                    Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue
                }
                Remove-Item -LiteralPath $Path -Force
                [System.IO.File]::Move($tempPath, $Path)
            }
        } else {
            [System.IO.File]::Move($tempPath, $Path)
        }
        # Guarantee the final destination is owner-only, regardless of how the OS
        # move/replace carried (or stripped) the ACL from the staged temp file.
        Set-PrivateFilePermissions -Path $Path
    } catch {
        if (Test-Path -LiteralPath $tempPath) {
            Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue
        }
        throw
    }
}

$sharedSecret    = New-RandomSecret -ByteCount $SharedSecretBytes
$registrationKey = New-RandomSecret -ByteCount $RegistrationKeyBytes

$sharedSecretBits  = $SharedSecretBytes * 8
$registrationBits  = $RegistrationKeyBytes * 8

$report = @(
    "DSC Admin Console - generated secrets",
    "=====================================",
    "",
    ("{0,-40} {1}" -f "web_ui.shared_secret", $sharedSecret),
    ("{0,-40} {1}" -f "dsc_pullserver.registrationKey", $registrationKey),
    "",
    ("shared_secret:    {0} chars / ~{1} bits of entropy" -f $sharedSecret.Length, $sharedSecretBits),
    ("registrationKey:  {0} chars / ~{1} bits of entropy" -f $registrationKey.Length, $registrationBits),
    "",
    "Add these values to your config.json and store the file outside of source",
    "control. Do not commit the generated secrets to a repository."
)

if ($AsJson) {
    $json = @"
{
  "dsc_pullserver": {
    "registrationKey": "$registrationKey"
  },
  "web_ui": {
    "shared_secret": "$sharedSecret"
  }
}
"@
    $report += ""
    $report += "Ready-to-paste JSON block:"
    $report += $json
}

$reportText = $report -join [Environment]::NewLine

if ($OutputFile) {
    if ([System.IO.Path]::IsPathRooted($OutputFile)) {
        $fullPath = [System.IO.Path]::GetFullPath($OutputFile)
    } else {
        # Resolve relative to the current PowerShell location (same as earlier
        # versions); Join-Path must not prepend the CWD onto a rooted path.
        $fullPath = [System.IO.Path]::GetFullPath((Join-Path (Get-Location) $OutputFile))
    }
    # Creates (or securely replaces) the destination with owner-only permissions.
    # This refuses symlink/reparse-point targets and any existing destination that
    # is not already restricted to the current user, and never preserves a broad
    # inherited ACL/mode.
    Write-PrivateSecretFile -Path $fullPath -Content $reportText
    # The restricted file is the only channel for the secret material: never echo
    # $reportText to the host, where a transcript or CI log could retain it.
    Write-Host "Secrets written to: $fullPath"
    Write-Host ""
    Write-Host "This file contains secret material. Review the suggested permissions"
    Write-Host "and keep it out of source control. To print the values to the console,"
    Write-Host "re-run with -PrintSecrets (unsafe in transcripted or CI executions)."
} elseif ($PrintSecrets) {
    Write-Host $reportText
} else {
    Write-Host "No output channel selected. The generated secrets are not shown here."
    Write-Host ""
    Write-Host "  -OutputFile <path>  write the secrets to a file restricted to the current user (recommended)"
    Write-Host "  -PrintSecrets       print the secrets to the console (unsafe in transcripted or CI executions)"
    Write-Host "  -AsJson             add a ready-to-paste JSON block to the output"
}
