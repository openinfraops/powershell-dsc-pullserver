# Installs or removes MSI packages with the Package resource, which comes with Windows.
Configuration software {
    param(
        [Parameter(Mandatory = $true)][string]$NodeName,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$Configurations
    )

    Import-DscResource -ModuleName PSDesiredStateConfiguration

    Node $NodeName {
        $packages = $Configurations['software::Msi']
        foreach ($key in @($packages.Keys | Sort-Object)) {
            $item = $packages[$key]
            Package $key {
                Name       = $item.Name
                ProductId  = $item.ProductId
                Path       = $item.Path
                Arguments  = [string]$item.Arguments
                # 0: done. 3010: done, a reboot is needed.
                ReturnCode = @(0, 3010)
                Ensure     = if ($item.Ensure) { $item.Ensure } else { 'Present' }
            }
        }
    }
}
