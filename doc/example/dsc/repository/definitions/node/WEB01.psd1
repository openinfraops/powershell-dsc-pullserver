# The node WEB01 only. This layer is read last, so it wins: WEB01 is the only web server
# that keeps the print spooler.
@{
    'baseline::Service' = @(
        @{ Name = 'Spooler'; StartupType = 'Automatic'; State = 'Running' }
    )
}
