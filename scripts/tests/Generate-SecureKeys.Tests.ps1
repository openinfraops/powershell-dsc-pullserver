<#
.SYNOPSIS
    Pester tests for scripts/Generate-SecureKeys.ps1.

.DESCRIPTION
    Verifies the -OutputFile security contract: the generated secret file is
    always created (or overwritten) with owner-only permissions, broad
    permissions on an existing destination are never preserved, and
    symlink/reparse-point destinations are refused.

    Platform-specific assertions:
      - Windows: a protected DACL granting FullControl only to the current user.
      - Unix-like: POSIX mode 0600 (group/other have no access).

    Run (from the repo root):
        Invoke-Pester .\scripts\tests\Generate-SecureKeys.Tests.ps1

.NOTES
    These tests exercise the real script as a black box, so they drive the same
    code an operator runs (no internal functions are stubbed).
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"

Describe "Generate-SecureKeys.ps1 -OutputFile" {

    BeforeAll {
        $script:ScriptPath = Join-Path $PSScriptRoot "..\Generate-SecureKeys.ps1"
        $script:IsWindowsHost = [System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT

        # Re-implements the same privacy criterion the script enforces, so the
        # tests assert on an independent reading of the resulting file's ACL/mode.
        function Test-FileIsOwnerPrivate {
            param([Parameter(Mandatory = $true)][string]$Path)
            if (-not (Test-Path -LiteralPath $Path)) { return $false }
            if ($script:IsWindowsHost) {
                $acl = Get-Acl -LiteralPath $Path
                if (-not $acl.AreAccessRulesProtected) { return $false }
                $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
                foreach ($rule in $acl.Access) {
                    if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
                        continue
                    }
                    $ruleSid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
                    if ($ruleSid -ne $sid) { return $false }
                }
                return $true
            } else {
                $mode = [System.IO.File]::GetUnixFileMode($Path)
                # 0o077 = group/other rwx; any bit set means the file is not owner-only.
                return (($mode -band 0x3F) -eq 0)
            }
        }

        function New-SecretsTempDir {
            $dir = Join-Path ([System.IO.Path]::GetTempPath()) ("gsk-" + [System.Guid]::NewGuid().ToString("N"))
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            return $dir
        }

        function Remove-SecretsTempDir {
            param([Parameter(Mandatory = $true)][string]$Path)
            if (Test-Path -LiteralPath $Path) {
                Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue
            }
        }

        # Runs the script with -OutputFile and suppresses its host output,
        # returning any thrown error message (or $null on success).
        function Invoke-SecretKeyScript {
            param([Parameter(Mandatory = $true)][string]$OutputFile)
            $err = $null
            try {
                & $script:ScriptPath -OutputFile $OutputFile *> $null
            } catch {
                $err = $_.Exception.Message
            }
            return $err
        }
    }

    BeforeEach {
        $script:testDir = New-SecretsTempDir
    }

    AfterEach {
        Remove-SecretsTempDir -Path $script:testDir
    }

    It "creates a new file that is restricted to the current user" {
        $dest = Join-Path $script:testDir "keys.txt"
        $err = Invoke-SecretKeyScript -OutputFile $dest
        $err | Should -BeNullOrEmpty
        $dest | Should -Exist
        Test-FileIsOwnerPrivate -Path $dest | Should -BeTrue
    }

    It "writes the secret report into the file" {
        $dest = Join-Path $script:testDir "keys.txt"
        Invoke-SecretKeyScript -OutputFile $dest | Should -BeNullOrEmpty
        $content = [System.IO.File]::ReadAllText($dest)
        $content | Should -Match "web_ui.shared_secret"
        $content | Should -Match "dsc_pullserver.registrationKey"
    }

    It "creates a file relative to the current location" {
        Push-Location $script:testDir
        try {
            Invoke-SecretKeyScript -OutputFile ".\rel.txt" | Should -BeNullOrEmpty
            (Join-Path $script:testDir "rel.txt") | Should -Exist
            Test-FileIsOwnerPrivate -Path (Join-Path $script:testDir "rel.txt") | Should -BeTrue
        } finally {
            Pop-Location
        }
    }

    It "overwrites an existing owner-only file and keeps it owner-only" {
        $dest = Join-Path $script:testDir "keys.txt"
        Invoke-SecretKeyScript -OutputFile $dest | Should -BeNullOrEmpty
        # Second run overwrites the (already private) destination.
        Invoke-SecretKeyScript -OutputFile $dest | Should -BeNullOrEmpty
        Test-FileIsOwnerPrivate -Path $dest | Should -BeTrue
    }

    It "refuses to overwrite an existing file that is not owner-only" {
        $dest = Join-Path $script:testDir "broad.txt"
        [System.IO.File]::WriteAllText($dest, "legacy", (New-Object System.Text.UTF8Encoding($false)))

        if ($script:IsWindowsHost) {
            # Grant Everyone read access so the file is clearly not owner-only.
            $acl = Get-Acl -LiteralPath $dest
            $everyone = New-Object System.Security.Principal.SecurityIdentifier("S-1-1-0")
            $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($everyone, 'Read', 'Allow')
            $acl.AddAccessRule($rule)
            # Same edition-appropriate .NET API as the script (Set-Acl can demand
            # SeSecurityPrivilege; SetAccessControl is Framework-only in 5.1).
            if ($PSVersionTable.PSEdition -eq 'Core') {
                [System.IO.FileSystemAclExtensions]::SetAccessControl([System.IO.FileInfo]$dest, $acl)
            } else {
                [System.IO.File]::SetAccessControl($dest, $acl)
            }
        } else {
            # chmod 0644: group/other read.
            [System.IO.File]::SetUnixFileMode($dest, 0x1A4) # 0o644
        }

        $err = Invoke-SecretKeyScript -OutputFile $dest
        $err | Should -Not -BeNullOrEmpty
        # The existing destination must be left untouched (no secret written).
        [System.IO.File]::ReadAllText($dest) | Should -Be "legacy"
    }

    It "rejects a symlink/reparse-point destination" {
        $real = Join-Path $script:testDir "real.txt"
        Invoke-SecretKeyScript -OutputFile $real | Should -BeNullOrEmpty

        $link = Join-Path $script:testDir "link"
        $created = $false
        # Symlinks need elevation on Windows; directory junctions do not. Try a
        # junction (reparse point) first, then a symlink, and skip if neither can
        # be created on this host.
        try {
            New-Item -ItemType Junction -Path $link -Target (Split-Path -Parent $real) -Force -ErrorAction Stop | Out-Null
            $created = $true
        } catch {
            try {
                New-Item -ItemType SymbolicLink -Path $link -Target $real -Force -ErrorAction Stop | Out-Null
                $created = $true
            } catch {
                $created = $false
            }
        }

        if (-not $created) {
            Set-ItResult -Skipped -Because "Cannot create a symbolic link/junction on this host (requires administrator)."
            return
        }

        # A destination that resolves through the reparse point must be refused.
        $target = Join-Path $link "out.txt"
        $err = Invoke-SecretKeyScript -OutputFile $target
        $err | Should -Not -BeNullOrEmpty
        (Test-Path -LiteralPath $target) | Should -BeFalse
    }
}
