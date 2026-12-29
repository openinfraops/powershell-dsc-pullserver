param(
    [Parameter(Mandatory = $true)]
    [string]$SourcePath,

    [string]$InstallPath,
    [string]$RegistryKeyPath = "HKLM:\SOFTWARE\go-dsc-pull\DSC-Admin-Console",
    [string]$ExeName = "DSC-Admin-Console.exe",
    [string]$ServiceName = "DSC-Console",
    [string]$MigrationScriptPath,
    [switch]$RunMigration,
    [switch]$OverwriteConfig,
    [switch]$NoServiceRestart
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

function Get-InstallPathFromRegistry {
    param([Parameter(Mandatory = $true)][string]$KeyPath)

    if (-not (Test-Path -Path $KeyPath)) {
        return $null
    }

    $props = Get-ItemProperty -Path $KeyPath -ErrorAction Stop
    return $props.InstallPath
}

function Get-ServiceNameFromRegistry {
    param([Parameter(Mandatory = $true)][string]$KeyPath)

    if (-not (Test-Path -Path $KeyPath)) {
        return $null
    }

    $props = Get-ItemProperty -Path $KeyPath -ErrorAction Stop
    return $props.ServiceName
}

function Copy-DirectoryContent {
    param(
        [Parameter(Mandatory = $true)][string]$From,
        [Parameter(Mandatory = $true)][string]$To,
        [switch]$SkipConfig
    )

    if (-not (Test-Path -Path $To)) {
        throw "InstallPath introuvable: $To"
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
# parent grants write to standard users. Call it again after copying content
# (Copy-Item preserves the destination file's existing ACL, so overwritten files
# must be re-protected).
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
    # Disable inheritance and drop every existing rule so only the protected
    # rules below remain, revoking any pre-existing grant to a standard user.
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
    # ACL from the root.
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

function Stop-AppServiceIfExists {
    param([Parameter(Mandatory = $true)][string]$Name)

    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        Write-Host "Service non trouve, poursuite sans arret: $Name"
        return $false
    }

    if ($svc.Status -ne 'Stopped') {
        Stop-Service -Name $Name -Force
        $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
    }

    Write-Host "Service arrete: $Name"
    return $true
}

function Start-AppServiceIfExists {
    param([Parameter(Mandatory = $true)][string]$Name)

    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        Write-Host "Service non trouve, aucun redemarrage: $Name"
        return
    }

    Start-Service -Name $Name
    $svc.Refresh()
    Write-Host "Service demarre: $Name"
}

function Run-MssqlMigrationFromConfig {
    param(
        [Parameter(Mandatory = $true)][string]$ConfigPath,
        [Parameter(Mandatory = $true)][string]$SqlPath
    )

    if (-not (Test-Path -Path $ConfigPath -PathType Leaf)) {
        throw "config.json introuvable: $ConfigPath"
    }

    if (-not (Test-Path -Path $SqlPath -PathType Leaf)) {
        throw "Script SQL introuvable: $SqlPath"
    }

    $sqlcmd = Get-Command sqlcmd -ErrorAction SilentlyContinue
    if ($null -eq $sqlcmd) {
        throw "sqlcmd n est pas disponible."
    }

    $cfg = Get-Content -Raw -Path $ConfigPath | ConvertFrom-Json
    if ($null -eq $cfg.database -or [string]::IsNullOrWhiteSpace($cfg.database.driver)) {
        throw "Configuration database invalide dans config.json"
    }

    if ($cfg.database.driver.ToLowerInvariant() -ne "mssql") {
        throw "Migration automatique supportee uniquement pour le driver mssql."
    }

    $server = "{0},{1}" -f $cfg.database.server, $cfg.database.port
    & $sqlcmd.Source -S $server -d $cfg.database.name -U $cfg.database.user -P $cfg.database.password -b -i $SqlPath
    if ($LASTEXITCODE -ne 0) {
        throw "Echec execution migration SQL."
    }

    Write-Host "Migration SQL executee: $SqlPath"
}

function Update-RegistryMetadata {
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
    New-ItemProperty -Path $KeyPath -Name "UpdatedAtUtc" -PropertyType String -Value ((Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")) -Force | Out-Null
    if ($ServiceNameValue) {
        New-ItemProperty -Path $KeyPath -Name "ServiceName" -PropertyType String -Value $ServiceNameValue -Force | Out-Null
    }
    if ($VersionValue) {
        New-ItemProperty -Path $KeyPath -Name "Version" -PropertyType String -Value $VersionValue -Force | Out-Null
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

if ([string]::IsNullOrWhiteSpace($InstallPath)) {
    $InstallPath = Get-InstallPathFromRegistry -KeyPath $RegistryKeyPath
}

if (-not $PSBoundParameters.ContainsKey('ServiceName')) {
    $serviceNameFromRegistry = Get-ServiceNameFromRegistry -KeyPath $RegistryKeyPath
    if (-not [string]::IsNullOrWhiteSpace($serviceNameFromRegistry)) {
        $ServiceName = $serviceNameFromRegistry
    }
}

if ([string]::IsNullOrWhiteSpace($InstallPath)) {
    throw "InstallPath manquant et aucune valeur trouvee dans le registre ($RegistryKeyPath)."
}

$resolvedInstallPath = [System.IO.Path]::GetFullPath($InstallPath)
$serviceWasHandled = $false

if (-not $NoServiceRestart) {
    $serviceWasHandled = Stop-AppServiceIfExists -Name $ServiceName
}

try {
    if ($RunMigration) {
        if ([string]::IsNullOrWhiteSpace($MigrationScriptPath)) {
            throw "-RunMigration requiert -MigrationScriptPath."
        }

        $migrationPath = if ([System.IO.Path]::IsPathRooted($MigrationScriptPath)) { $MigrationScriptPath } else { Join-Path $source $MigrationScriptPath }
        $migrationPath = Resolve-AbsolutePath -Path $migrationPath
        $configPath = Join-Path $resolvedInstallPath "config.json"
        Run-MssqlMigrationFromConfig -ConfigPath $configPath -SqlPath $migrationPath
    }

    $skipConfig = $false
    if ((Test-Path -Path (Join-Path $resolvedInstallPath "config.json")) -and (-not $OverwriteConfig)) {
        $skipConfig = $true
    }

    Copy-DirectoryContent -From $source -To $resolvedInstallPath -SkipConfig:$skipConfig

    # Re-apply the protected ACL to the copied/overwritten files (Copy-Item
    # preserves the destination file's ACL), so the code tree is never writable
    # by a standard user or the service account, which only reads it.
    $readAccount = Get-ServiceReadAccount -Name $ServiceName
    Protect-InstallTree -Root $resolvedInstallPath -ReadAccount $readAccount
    if ($readAccount) {
        Write-Host "Acces en lecture accorde au compte de service: $readAccount"
        Write-Warning "Ce compte ne peut pas ecrire dans $resolvedInstallPath : une base SQLite doit etre dans un autre dossier."
    }
    Set-ServiceRecovery -Name $ServiceName

    $installedExePath = Join-Path $resolvedInstallPath $ExeName
    $version = $null
    if (Test-Path -Path $installedExePath -PathType Leaf) {
        $version = (Get-Item -Path $installedExePath).VersionInfo.ProductVersion
    }
    Update-RegistryMetadata -KeyPath $RegistryKeyPath -PathValue $resolvedInstallPath -VersionValue $version -ServiceNameValue $ServiceName
    Ensure-AppwizUninstallEntry -KeyPath $AppwizUninstallKeyPath -InstallPathValue $resolvedInstallPath -ExePath $installedExePath -ServiceNameValue $ServiceName -VersionValue $version

    Write-Host "Mise a jour terminee."
    Write-Host "InstallPath registre: $resolvedInstallPath"
    Write-Host "ServiceName registre: $ServiceName"
    Write-Host "Entree Appwiz mise a jour: $AppwizUninstallKeyPath"
    if ($skipConfig) {
        Write-Host "config.json existant conserve (utiliser -OverwriteConfig pour l ecraser)."
    }
}
finally {
    if (-not $NoServiceRestart -and $serviceWasHandled) {
        Start-AppServiceIfExists -Name $ServiceName
    }
}
