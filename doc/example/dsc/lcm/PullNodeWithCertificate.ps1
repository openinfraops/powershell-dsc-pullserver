# Same as PullNode.ps1, for a node that has its own certificate, for example from your
# internal certificate authority. Needed when its configuration holds credentials: the
# server encrypts them for the certificate that the node presents, and the LCM decrypts
# them with the one given here.
#
# The certificate and its private key must be in Cert:\LocalMachine\My. Requirements:
# RSA key, Document Encryption usage, and key usage KeyEncipherment or DataEncipherment.
#
# Run on the node, in Windows PowerShell 5.1, as Administrator:
#
#   . .\PullNodeWithCertificate.ps1
#   PullNodeWithCertificate -CertificateThumbprint <thumbprint> -OutputPath C:\Temp\PullNode   # asks for the registration key
#   Set-DscLocalConfigurationManager -Path C:\Temp\PullNode -Verbose
#   Remove-Item C:\Temp\PullNode -Recurse        # the file holds the registration key
#   Update-DscConfiguration -Wait -Verbose       # first pull, without waiting 30 minutes
#
# ConfigurationNames is left out on purpose: the node is linked to the configuration that
# has its own name, and an administrator can link another one.
[DSCLocalConfigurationManager()]
Configuration PullNodeWithCertificate {
    param(
        [Parameter(Mandatory = $true)][string]$RegistrationKey,
        [Parameter(Mandatory = $true)][ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$CertificateThumbprint,
        [string]$ServerUrl = 'https://dsc.contoso.com:8484/PSDSCPullServer.svc'
    )

    Node 'localhost' {
        Settings {
            RefreshMode                    = 'Pull'
            RefreshFrequencyMins           = 30
            ConfigurationMode              = 'ApplyAndAutoCorrect'
            ConfigurationModeFrequencyMins = 30
            RebootNodeIfNeeded             = $false
            CertificateID                  = $CertificateThumbprint
        }

        # Where the configuration comes from.
        ConfigurationRepositoryWeb PullServer {
            ServerURL       = $ServerUrl
            RegistrationKey = $RegistrationKey
            CertificateID   = $CertificateThumbprint
        }

        # Where the DSC resource modules come from.
        ResourceRepositoryWeb PullModules {
            ServerURL       = $ServerUrl
            RegistrationKey = $RegistrationKey
            CertificateID   = $CertificateThumbprint
        }

        # Where the reports go. Without it, the node never counts as validated in its ring.
        ReportServerWeb PullReports {
            ServerURL       = $ServerUrl
            RegistrationKey = $RegistrationKey
            CertificateID   = $CertificateThumbprint
        }
    }
}
