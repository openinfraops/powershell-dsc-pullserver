# Every node with the tag Application = intranet.
@{
    'baseline::File' = @(
        @{
            Name            = 'IntranetContent'
            SourcePath      = '\\fileserver\deploy\intranet'
            DestinationPath = 'C:\inetpub\intranet'
            # To read the share with an account, add both keys. Encrypt the password with
            # Convert-DSCPassword: never commit it in plain text.
            # Username      = 'CONTOSO\svc-deploy'
            # Password      = '[Encrypted]-----BEGIN CMS-----...-----END CMS-----'
        }
    )
}
