# Called by Compile-Configurations.ps1 with the merged layers of one node. The entries of
# 'baseline::<Resource>' arrive as a dictionary whose keys are the names.
#
# The keys are sorted, so that the resources keep the same order at each compilation.
Configuration baseline {
    param(
        [Parameter(Mandatory = $true)][string]$NodeName,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$Configurations
    )

    Import-DscResource -ModuleName PSDesiredStateConfiguration

    Node $NodeName {
        $features = $Configurations['baseline::WindowsFeature']
        foreach ($key in @($features.Keys | Sort-Object)) {
            $item = $features[$key]
            if ($item.DependsOn) {
                WindowsFeature $key {
                    Name      = $item.Name
                    Ensure    = $item.Ensure
                    DependsOn = $item.DependsOn
                }
            } else {
                WindowsFeature $key {
                    Name   = $item.Name
                    Ensure = $item.Ensure
                }
            }
        }

        $services = $Configurations['baseline::Service']
        foreach ($key in @($services.Keys | Sort-Object)) {
            $item = $services[$key]
            Service $key {
                Name        = $item.Name
                StartupType = $item.StartupType
                State       = $item.State
            }
        }

        $registry = $Configurations['baseline::Registry']
        foreach ($key in @($registry.Keys | Sort-Object)) {
            $item = $registry[$key]
            Registry $key {
                Key       = $item.Key
                ValueName = $item.ValueName
                ValueType = $item.ValueType
                ValueData = $item.ValueData
                Force     = $true
                Ensure    = 'Present'
            }
        }

        $variables = $Configurations['baseline::Environment']
        foreach ($key in @($variables.Keys | Sort-Object)) {
            $item = $variables[$key]
            Environment $key {
                Name   = $item.Name
                Value  = $item.Value
                Ensure = 'Present'
            }
        }

        $files = $Configurations['baseline::File']
        foreach ($key in @($files.Keys | Sort-Object)) {
            $item = $files[$key]
            # The compiler removes Username and Password when the node has no certificate
            # that can encrypt them. The password is already a SecureString here.
            if ($item.Username -and $item.Password) {
                $credential = New-Object System.Management.Automation.PSCredential($item.Username, $item.Password)
                File $key {
                    Type            = 'Directory'
                    Recurse         = $true
                    SourcePath      = $item.SourcePath
                    DestinationPath = $item.DestinationPath
                    Credential      = $credential
                    Ensure          = 'Present'
                }
            } else {
                File $key {
                    Type            = 'Directory'
                    Recurse         = $true
                    SourcePath      = $item.SourcePath
                    DestinationPath = $item.DestinationPath
                    Ensure          = 'Present'
                }
            }
        }
    }
}
