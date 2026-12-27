# Every node with the tag Hostgroup = web.
@{
    'baseline::WindowsFeature' = @(
        @{ Name = 'Web-Server'; Ensure = 'Present' }
        @{ Name = 'Web-Mgmt-Console'; Ensure = 'Present'; DependsOn = '[WindowsFeature]Web-Server' }
    )
    'baseline::Registry'       = @(
        # Name identifies the entry in these files, ValueName is the registry value.
        @{
            Name      = 'DisableTls10Server'
            Key       = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server'
            ValueName = 'Enabled'
            ValueType = 'Dword'
            ValueData = '0'
        }
    )
}
