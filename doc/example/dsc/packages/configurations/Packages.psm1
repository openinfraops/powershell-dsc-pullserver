# Installs software with Chocolatey, through the cChoco module.
#
# The compiler loads every .psm1 of this folder for every node: once this file is in the
# repository, cChoco 2.6.0.0 must be installed on the pull server, or no node compiles.
Configuration packages {
    param(
        [Parameter(Mandatory = $true)][string]$NodeName,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$Configurations
    )

    # The nodes download this exact version from the Modules page.
    Import-DscResource -ModuleName cChoco -ModuleVersion 2.6.0.0

    Node $NodeName {
        # Chocolatey itself. ChocoInstallScriptUrl can point to a copy of the script on your
        # own network; without it, the node downloads it from chocolatey.org.
        cChocoInstaller Chocolatey {
            InstallDir = 'C:\ProgramData\chocolatey'
        }

        $sources = $Configurations['packages::Source']
        foreach ($key in @($sources.Keys | Sort-Object)) {
            $item = $sources[$key]
            cChocoSource $key {
                Name      = $item.Name
                Source    = $item.Location
                Priority  = $item.Priority
                Ensure    = 'Present'
                DependsOn = '[cChocoInstaller]Chocolatey'
            }
        }

        $packages = $Configurations['packages::Package']
        foreach ($key in @($packages.Keys | Sort-Object)) {
            $item = $packages[$key]
            if ($item.Ensure -eq 'Absent') {
                cChocoPackageInstaller $key {
                    Name      = $item.Name
                    Ensure    = 'Absent'
                    DependsOn = '[cChocoInstaller]Chocolatey'
                }
            } elseif ($item.Version) {
                cChocoPackageInstaller $key {
                    Name      = $item.Name
                    Version   = $item.Version
                    Ensure    = 'Present'
                    DependsOn = '[cChocoInstaller]Chocolatey'
                }
            } else {
                cChocoPackageInstaller $key {
                    Name      = $item.Name
                    Ensure    = 'Present'
                    DependsOn = '[cChocoInstaller]Chocolatey'
                }
            }
        }
    }
}
