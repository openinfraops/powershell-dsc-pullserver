# Every node with the tag Hostgroup = tools. A node can have several values, for example
# web and tools.
@{
    'packages::Source'  = @(
        # A folder or a feed of your own. Remove this entry to use chocolatey.org only.
        @{ Name = 'internal'; Location = '\\fileserver\chocolatey'; Priority = 1 }
    )
    'packages::Package' = @(
        # A fixed version: every ring then installs the same one.
        @{ Name = '7zip'; Version = '24.9.0' }
        # Without a version, the node installs the latest one at that moment.
        @{ Name = 'notepadplusplus' }
        @{ Name = 'putty'; Ensure = 'Absent' }
    )
}
