param(
    [string]$InstallPath,
    [string]$RegistryKeyPath = "HKLM:\SOFTWARE\go-dsc-pull\DSC-Admin-Console",
    [string]$AppwizUninstallKeyPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DSC-Admin-Console",
    [string]$ServiceName,
    [switch]$Force,
    [switch]$KeepConfig,
    [string]$BackupOperator
)

$ErrorActionPreference = "Stop"

function Assert-Admin {
    $currentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($currentIdentity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Ce script doit etre execute en tant qu administrateur."
    }
}

# Protect-ItemAcl applies a restrictive, non-inherited ACL to a file or
# directory. Inheritance is disabled and inherited ACEs are stripped so the item
# does not inherit the (often overly permissive) default %ProgramData% ACL. Only
# BUILTIN\Administrators and NT AUTHORITY\SYSTEM are granted full control;
# an optional backup/operator account receives read access. This keeps the
# secret-bearing config.json from being readable by ordinary local users.
function Protect-ItemAcl {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [string[]]$Grant = @()
    )

    $acl = Get-Acl -Path $Path
    # Disable inheritance and remove all inherited ACEs.
    $acl.SetAccessRuleProtection($true, $false)
    # Drop every remaining (explicit) ACE so we start from a minimal set.
    foreach ($rule in @($acl.Access)) {
        [void]$acl.RemoveAccessRule($rule)
    }

    $full = [System.Security.AccessControl.FileSystemRights]::FullControl
    $read = [System.Security.AccessControl.FileSystemRights]::Read -bor `
            [System.Security.AccessControl.FileSystemRights]::ReadAndExecute
    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor `
               [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow

    $admin = New-Object System.Security.Principal.NTAccount("BUILTIN\Administrators")
    $system = New-Object System.Security.Principal.NTAccount("NT AUTHORITY\SYSTEM")
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($admin, $full, $inherit, $prop, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($system, $full, $inherit, $prop, $allow)))

    foreach ($grant in $Grant) {
        $account = New-Object System.Security.Principal.NTAccount($grant)
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($account, $read, $inherit, $prop, $allow)))
    }

    Set-Acl -Path $Path -AclObject $acl
}

function Get-RegistryValueOrNull {
    param(
        [Parameter(Mandatory = $true)][string]$KeyPath,
        [Parameter(Mandatory = $true)][string]$Name
    )

    if (-not (Test-Path -Path $KeyPath)) {
        return $null
    }

    try {
        $props = Get-ItemProperty -Path $KeyPath -ErrorAction Stop
        return $props.$Name
    }
    catch {
        return $null
    }
}

function Stop-AndDeleteServiceIfExists {
    param([Parameter(Mandatory = $true)][string]$Name)

    if ([string]::IsNullOrWhiteSpace($Name)) {
        return
    }

    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        Write-Host "Service non trouve: $Name"
        return
    }

    if ($svc.Status -ne 'Stopped') {
        Stop-Service -Name $Name -Force
        $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
        Write-Host "Service arrete: $Name"
    }

    & sc.exe delete $Name | Out-Null
    Write-Host "Service supprime: $Name"
}

Assert-Admin

if ([string]::IsNullOrWhiteSpace($InstallPath)) {
    $InstallPath = Get-RegistryValueOrNull -KeyPath $RegistryKeyPath -Name "InstallPath"
}

if ([string]::IsNullOrWhiteSpace($ServiceName)) {
    $ServiceName = Get-RegistryValueOrNull -KeyPath $RegistryKeyPath -Name "ServiceName"
}

if ([string]::IsNullOrWhiteSpace($ServiceName)) {
    $ServiceName = "DSC-Console"
}

if (-not $Force) {
    $target = if ([string]::IsNullOrWhiteSpace($InstallPath)) { "l installation" } else { $InstallPath }
    $answer = Read-Host "Confirmer la desinstallation de $target ? (O/N)"
    if ($answer -notin @("O", "o", "Y", "y")) {
        Write-Host "Desinstallation annulee."
        exit 0
    }
}

Stop-AndDeleteServiceIfExists -Name $ServiceName

if (-not [string]::IsNullOrWhiteSpace($InstallPath) -and (Test-Path -Path $InstallPath -PathType Container)) {
    if ($KeepConfig -and (Test-Path -Path (Join-Path $InstallPath "config.json") -PathType Leaf)) {
        Write-Host "ATTENTION: -KeepConfig conserve config.json qui contient des secrets identifiants."
        $backupDir = Join-Path $env:ProgramData "go-dsc-pull"
        if (-not (Test-Path -Path $backupDir)) {
            New-Item -Path $backupDir -ItemType Directory -Force | Out-Null
        }
        # Protect the backup directory (disable inheritance, Administrators+SYSTEM
        # full control, optional backup operator read) so a default %ProgramData%
        # ACL does not expose the secret-bearing file to ordinary users.
        $granted = @()
        if (-not [string]::IsNullOrWhiteSpace($BackupOperator)) {
            $granted += $BackupOperator
        }
        Protect-ItemAcl -Path $backupDir -Grant $granted

        Copy-Item -Path (Join-Path $InstallPath "config.json") -Destination (Join-Path $backupDir "config.json") -Force
        # Protect the copied config.json explicitly rather than relying on any
        # inherited ACL from %ProgramData%.
        Protect-ItemAcl -Path (Join-Path $backupDir "config.json") -Grant $granted
        Write-Host "config.json sauvegarde dans: $backupDir\\config.json (ACL restreintes)"
    }

    Remove-Item -Path $InstallPath -Recurse -Force
    Write-Host "Dossier supprime: $InstallPath"
}

if (Test-Path -Path $RegistryKeyPath) {
    Remove-Item -Path $RegistryKeyPath -Recurse -Force
    Write-Host "Cle registre supprimee: $RegistryKeyPath"
}

if (Test-Path -Path $AppwizUninstallKeyPath) {
    Remove-Item -Path $AppwizUninstallKeyPath -Recurse -Force
    Write-Host "Entree Appwiz supprimee: $AppwizUninstallKeyPath"
}

Write-Host "Desinstallation terminee."
