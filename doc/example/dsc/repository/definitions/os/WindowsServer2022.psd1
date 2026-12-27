# Every node with the tag OS = WindowsServer2022.
@{
    'baseline::WindowsFeature' = @(
        @{ Name = 'Telnet-Client'; Ensure = 'Absent' }
        @{ Name = 'FS-SMB1'; Ensure = 'Absent' }
    )
    'baseline::Service'        = @(
        @{ Name = 'Spooler'; StartupType = 'Disabled'; State = 'Stopped' }
    )
}
