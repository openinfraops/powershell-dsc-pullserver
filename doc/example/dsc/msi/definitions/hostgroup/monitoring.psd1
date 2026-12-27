# Every node with the tag Hostgroup = monitoring.
@{
    'software::Msi' = @(
        @{
            Name      = 'Contoso Monitoring Agent'
            # The product code of the MSI. It tells whether the package is installed, and it
            # changes with each version: a new MSI needs its new code here.
            ProductId = '{00000000-0000-0000-0000-000000000000}'
            Path      = '\\fileserver\deploy\monitoring-agent-5.2.msi'
            Arguments = 'SERVER=monitoring.contoso.com'
        }
    )
}
