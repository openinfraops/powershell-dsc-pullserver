# Settings of a node (LCM) that pulls from this server. Run on the node, in Windows
# PowerShell 5.1, as Administrator:
#
#   . .\PullNode.ps1
#   PullNode -OutputPath C:\Temp\PullNode        # asks for the registration key
#   Set-DscLocalConfigurationManager -Path C:\Temp\PullNode -Verbose
#   Remove-Item C:\Temp\PullNode -Recurse        # the file holds the registration key
#   Update-DscConfiguration -Wait -Verbose       # first pull, without waiting 30 minutes
#
# ConfigurationNames is left out on purpose: the node is linked to the configuration that
# has its own name, and an administrator can link another one.
[DSCLocalConfigurationManager()]
Configuration PullNode {
    param(
        [Parameter(Mandatory = $true)][string]$RegistrationKey,
        [string]$ServerUrl = 'https://dsc.contoso.com:8484/PSDSCPullServer.svc'
    )

    Node 'localhost' {
        Settings {
            RefreshMode                    = 'Pull'
            RefreshFrequencyMins           = 30
            ConfigurationMode              = 'ApplyAndAutoCorrect'
            ConfigurationModeFrequencyMins = 30
            RebootNodeIfNeeded             = $false
        }

        # Where the configuration comes from.
        ConfigurationRepositoryWeb PullServer {
            ServerURL       = $ServerUrl
            RegistrationKey = $RegistrationKey
        }

        # Where the DSC resource modules come from.
        ResourceRepositoryWeb PullModules {
            ServerURL       = $ServerUrl
            RegistrationKey = $RegistrationKey
        }

        # Where the reports go. Without it, the node never counts as validated in its ring.
        ReportServerWeb PullReports {
            ServerURL       = $ServerUrl
            RegistrationKey = $RegistrationKey
        }
    }
}
