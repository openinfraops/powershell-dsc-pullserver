@{
    # Module manifest for module 'DSCPullServer'
    RootModule = 'DSCPullServer.psm1'
    ModuleVersion = '1.0.2'
    GUID = 'b1e1e1e1-0000-4000-8000-000000000001'
    Author = 'Charles GERARD-LE METAYER'
    Copyright = '(c) 2026 Charles GERARD-LE METAYER. All rights reserved.'
    Description = 'Module PowerShell pour interagir avec le DSC Pull Server Go.'
    PowerShellVersion = '5.1'
    FunctionsToExport = @('Get-DSCPullServerAgent','Get-DSCPullServerReport','Connect-DSCPullServer','Test-DSCPullServerToken','Add-DSCPullServerModule','Get-DSCPullServerModule','Remove-DSCPullServerModule','Get-DSCPullServerConfiguration','Add-DSCPullServerConfiguration','Remove-DSCPullServerConfiguration','Convert-DSCPassword')
    CmdletsToExport = @()
    VariablesToExport = @()
    AliasesToExport = @()
    PrivateData = @{
        PSData = @{
            ProjectUri = 'https://github.com/openinfraops/powershell-dsc-pullserver'
            LicenseUri = 'https://github.com/openinfraops/powershell-dsc-pullserver/blob/main/LICENSE'
        }
    }
}