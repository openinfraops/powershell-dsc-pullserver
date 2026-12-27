# The smallest useful configuration: one node, no Git repository.
#
#   . .\WebServer.ps1
#   WebServer -OutputPath .\out
#
# Then upload .\out\WEB01.mof on the Configurations page of the console.
Configuration WebServer {
    Import-DscResource -ModuleName PSDesiredStateConfiguration

    # The MOF takes this name. A node that registers as WEB01 is linked to it.
    Node 'WEB01' {
        WindowsFeature WebServer {
            Name   = 'Web-Server'
            Ensure = 'Present'
        }

        Service W3SVC {
            Name        = 'W3SVC'
            StartupType = 'Automatic'
            State       = 'Running'
            DependsOn   = '[WindowsFeature]WebServer'
        }
    }
}
