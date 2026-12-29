param(
    [Parameter(Mandatory = $true)]
    [string]$SourcePath,

    [string]$InstallPath = "$env:ProgramFiles\DSC-Admin-Console",
    [string]$RegistryKeyPath = "HKLM:\SOFTWARE\go-dsc-pull\DSC-Admin-Console",
    [string]$ExeName = "DSC-Admin-Console.exe",
    [string]$ServiceName = "DSC-Console",
    [string]$DisplayName = "DSC-Admin-Console",
    [switch]$CreateService,
    [switch]$OverwriteConfig
)

$ErrorActionPreference = "Stop"
$AppwizUninstallKeyPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DSC-Admin-Console"

function Assert-Admin {
    $currentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($currentIdentity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Ce script doit etre execute en tant qu administrateur."
    }
}

function Resolve-AbsolutePath {
    param([Parameter(Mandatory = $true)][string]$Path)
    return (Resolve-Path -Path $Path).Path
}

function Copy-DirectoryContent {
    param(
        [Parameter(Mandatory = $true)][string]$From,
        [Parameter(Mandatory = $true)][string]$To,
        [switch]$SkipConfig
    )

    if (-not (Test-Path -Path $To)) {
        New-Item -ItemType Directory -Path $To -Force | Out-Null
    }

    Get-ChildItem -Path $From -Force | ForEach-Object {
        if ($SkipConfig -and $_.PSIsContainer -eq $false -and $_.Name -ieq "config.json") {
            return
        }
        Copy-Item -Path $_.FullName -Destination $To -Recurse -Force
    }
}

# Protect-InstallTree makes the installation (code) tree writable only by
# Administrators and SYSTEM. The service binary (run as LocalSystem by default)
# and the uninstall script (run by an administrator) live here, so a tree that a
# standard user or the service account can write lets a low-privilege principal
# replace them for later privileged execution. Inheritance is disabled and the
# owner is set to Administrators, so the ACL is authoritative even when the
# parent (e.g. a custom install path under a writable root) grants write to
# standard users. Call it once after creating/resolving the directory and again
# after copying content (Copy-Item preserves the destination file's existing
# ACL, so overwritten files must be re-protected).
function Protect-InstallTree {
    param(
        [Parameter(Mandatory = $true)][string]$Root,
        [string]$ReadAccount
    )

    if (-not (Test-Path -LiteralPath $Root -PathType Container)) {
        throw "InstallPath introuvable: $Root"
    }

    # By SID: Windows translates the names of these accounts (Administrateurs, Systeme).
    $admin = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")
    $system = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-18")

    $acl = (Get-Item -LiteralPath $Root).GetAccessControl()
    # Disable inheritance (do not inherit rules from the parent) and drop every
    # existing rule so only the protected rules below remain. A pre-existing
    # explicit grant to a standard user is thereby revoked.
    $acl.SetAccessRuleProtection($true, $false)
    $acl.Access | ForEach-Object { $acl.RemoveAccessRule($_) | Out-Null }
    try {
        $acl.SetOwner($admin)
    } catch {
        Write-Warning "Impossible de definir le proprietaire de $Root : $($_.Exception.Message)"
    }
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($admin, "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($system, "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")))
    if ($ReadAccount) {
        $reader = New-Object System.Security.Principal.NTAccount($ReadAccount)
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($reader, "ReadAndExecute", "ContainerInherit,ObjectInherit", "None", "Allow")))
    }
    [System.IO.Directory]::SetAccessControl($Root, $acl)

    # Re-apply inheritance to every existing child so it inherits the protected
    # ACL from the root (files copied over an existing wider-ACL file keep the
    # old ACL otherwise).
    Get-ChildItem -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object {
        try {
            $itemAcl = $_.GetAccessControl()
            $itemAcl.SetAccessRuleProtection($true, $true)
            # The children do not inherit any more: the read access is set on each one.
            if ($ReadAccount) {
                $inheritance = if ($_.PSIsContainer) { "ContainerInherit,ObjectInherit" } else { "None" }
                $itemAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($reader, "ReadAndExecute", $inheritance, "None", "Allow")))
            }
            $_.SetAccessControl($itemAcl)
        } catch { }
    }
}

# Get-ServiceReadAccount returns the account that runs the service when it is not
# LocalSystem, or $null. The installation tree is closed to everybody else, so this
# account needs an explicit read access.
function Get-ServiceReadAccount {
    param([Parameter(Mandatory = $true)][string]$Name)

    $service = Get-CimInstance -ClassName Win32_Service | Where-Object { $_.Name -ieq $Name }
    if ($null -eq $service -or [string]::IsNullOrWhiteSpace($service.StartName)) {
        return $null
    }
    $account = $service.StartName
    if ($account -in @("LocalSystem", "NT AUTHORITY\SYSTEM")) {
        return $null
    }
    if ($account.StartsWith(".\")) {
        $account = $env:COMPUTERNAME + $account.Substring(1)
    }
    try {
        [void](New-Object System.Security.Principal.NTAccount($account)).Translate([System.Security.Principal.SecurityIdentifier])
    } catch {
        Write-Warning "Compte de service introuvable, aucun droit de lecture accorde: $account"
        return $null
    }
    return $account
}

# Set-ServiceRecovery asks Windows to restart the service after a failure: by default
# it does nothing. failureflag covers the stops with an error code, which Windows does
# not count as a crash. Settings made by the administrator are left alone.
function Set-ServiceRecovery {
    param([Parameter(Mandatory = $true)][string]$Name)

    $key = Get-Item -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$Name" -ErrorAction SilentlyContinue
    if ($null -eq $key -or $null -ne $key.GetValue("FailureActions")) {
        return
    }
    & sc.exe failure $Name reset= 86400 actions= restart/60000/restart/60000/restart/300000 | Out-Null
    $failed = $LASTEXITCODE -ne 0
    & sc.exe failureflag $Name 1 | Out-Null
    if ($failed -or $LASTEXITCODE -ne 0) {
        Write-Warning "La relance automatique du service $Name n a pas pu etre configuree."
        return
    }
    Write-Host "Relance automatique configuree pour le service: $Name"
}

function Ensure-RegistryInstallPath {
    param(
        [Parameter(Mandatory = $true)][string]$KeyPath,
        [Parameter(Mandatory = $true)][string]$PathValue,
        [string]$VersionValue,
        [string]$ServiceNameValue
    )

    if (-not (Test-Path -Path $KeyPath)) {
        New-Item -Path $KeyPath -Force | Out-Null
    }

    New-ItemProperty -Path $KeyPath -Name "InstallPath" -PropertyType String -Value $PathValue -Force | Out-Null
    New-ItemProperty -Path $KeyPath -Name "InstalledAtUtc" -PropertyType String -Value ((Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")) -Force | Out-Null
    if ($ServiceNameValue) {
        New-ItemProperty -Path $KeyPath -Name "ServiceName" -PropertyType String -Value $ServiceNameValue -Force | Out-Null
    }
    if ($VersionValue) {
        New-ItemProperty -Path $KeyPath -Name "Version" -PropertyType String -Value $VersionValue -Force | Out-Null
    }
}

function Ensure-Service {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$BinaryPath,
        [string]$DisplayName = $Name
    )

    $existing = Get-Service -Name $Name -ErrorAction SilentlyContinue
    $binPathWithQuotes = '"' + $BinaryPath + '"'

    if ($null -eq $existing) {
        New-Service -Name $Name -BinaryPathName $binPathWithQuotes -DisplayName $DisplayName -StartupType Automatic | Out-Null
        Write-Host "Service cree: $Name (affichage: $DisplayName)"
    }
    else {
        & sc.exe config $Name binPath= $binPathWithQuotes start= auto DisplayName= $DisplayName | Out-Null
        Write-Host "Service mis a jour: $Name (affichage: $DisplayName)"
    }
}

function Ensure-AppwizUninstallEntry {
    param(
        [Parameter(Mandatory = $true)][string]$KeyPath,
        [Parameter(Mandatory = $true)][string]$InstallPathValue,
        [Parameter(Mandatory = $true)][string]$ExePath,
        [Parameter(Mandatory = $true)][string]$ServiceNameValue,
        [string]$VersionValue
    )

    if (-not (Test-Path -Path $KeyPath)) {
        New-Item -Path $KeyPath -Force | Out-Null
    }

    $displayVersion = if ([string]::IsNullOrWhiteSpace($VersionValue)) { "Unknown" } else { $VersionValue }
    $uninstallScriptPath = Join-Path $InstallPathValue "scripts\uninstall-windows.ps1"
    $uninstallCmd = "powershell.exe -ExecutionPolicy Bypass -File `"$uninstallScriptPath`" -InstallPath `"$InstallPathValue`" -ServiceName `"$ServiceNameValue`""
    $quietUninstallCmd = $uninstallCmd + " -Force"

    $estimatedSizeKb = 0
    if (Test-Path -Path $InstallPathValue -PathType Container) {
        $estimatedSizeKb = [int]([Math]::Round(((Get-ChildItem -Path $InstallPathValue -Recurse -Force -File | Measure-Object -Property Length -Sum).Sum / 1KB), 0))
    }

    New-ItemProperty -Path $KeyPath -Name "DisplayName" -PropertyType String -Value "DSC Admin Console" -Force | Out-Null
    New-ItemProperty -Path $KeyPath -Name "DisplayVersion" -PropertyType String -Value $displayVersion -Force | Out-Null
    New-ItemProperty -Path $KeyPath -Name "Publisher" -PropertyType String -Value "go-dsc-pull" -Force | Out-Null
    New-ItemProperty -Path $KeyPath -Name "InstallLocation" -PropertyType String -Value $InstallPathValue -Force | Out-Null
    New-ItemProperty -Path $KeyPath -Name "DisplayIcon" -PropertyType String -Value $ExePath -Force | Out-Null
    New-ItemProperty -Path $KeyPath -Name "UninstallString" -PropertyType String -Value $uninstallCmd -Force | Out-Null
    New-ItemProperty -Path $KeyPath -Name "QuietUninstallString" -PropertyType String -Value $quietUninstallCmd -Force | Out-Null
    New-ItemProperty -Path $KeyPath -Name "NoModify" -PropertyType DWord -Value 1 -Force | Out-Null
    New-ItemProperty -Path $KeyPath -Name "NoRepair" -PropertyType DWord -Value 1 -Force | Out-Null
    New-ItemProperty -Path $KeyPath -Name "EstimatedSize" -PropertyType DWord -Value $estimatedSizeKb -Force | Out-Null
}

Assert-Admin

$source = Resolve-AbsolutePath -Path $SourcePath
if (-not (Test-Path -Path $source -PathType Container)) {
    throw "SourcePath invalide: $SourcePath"
}

$expectedExe = Join-Path $source $ExeName
if (-not (Test-Path -Path $expectedExe -PathType Leaf)) {
    throw "Executable introuvable dans la source: $expectedExe"
}

$resolvedInstallPath = [System.IO.Path]::GetFullPath($InstallPath)
if (-not (Test-Path -Path $resolvedInstallPath)) {
    New-Item -ItemType Directory -Path $resolvedInstallPath -Force | Out-Null
}

# Harden the installation tree before it is populated (and validate that an
# existing tree can be secured). It will hold the service binary and the
# uninstall script, so it must not be writable by a standard user or the service
# account. An existing service that runs with its own account keeps a read access.
$readAccount = Get-ServiceReadAccount -Name $ServiceName
Protect-InstallTree -Root $resolvedInstallPath -ReadAccount $readAccount

$skipConfig = $false
if ((Test-Path -Path (Join-Path $resolvedInstallPath "config.json")) -and (-not $OverwriteConfig)) {
    $skipConfig = $true
}

Copy-DirectoryContent -From $source -To $resolvedInstallPath -SkipConfig:$skipConfig

# Re-apply the protected ACL to the copied/overwritten files (Copy-Item preserves
# the destination file's ACL).
Protect-InstallTree -Root $resolvedInstallPath -ReadAccount $readAccount

$installedExePath = Join-Path $resolvedInstallPath $ExeName
$version = $null
if (Test-Path -Path $installedExePath -PathType Leaf) {
    $version = (Get-Item -Path $installedExePath).VersionInfo.ProductVersion
}

Ensure-RegistryInstallPath -KeyPath $RegistryKeyPath -PathValue $resolvedInstallPath -VersionValue $version -ServiceNameValue $ServiceName
Ensure-AppwizUninstallEntry -KeyPath $AppwizUninstallKeyPath -InstallPathValue $resolvedInstallPath -ExePath $installedExePath -ServiceNameValue $ServiceName -VersionValue $version

if ($CreateService) {
    Ensure-Service -Name $ServiceName -BinaryPath $installedExePath -DisplayName $DisplayName
    Set-ServiceRecovery -Name $ServiceName
}

Write-Host "Installation terminee."
Write-Host "InstallPath enregistre dans le registre: $resolvedInstallPath"
Write-Host "ServiceName enregistre dans le registre: $ServiceName"
Write-Host "Entree Appwiz enregistree: $AppwizUninstallKeyPath"
if ($skipConfig) {
    Write-Host "config.json existant conserve (utiliser -OverwriteConfig pour l ecraser)."
}
