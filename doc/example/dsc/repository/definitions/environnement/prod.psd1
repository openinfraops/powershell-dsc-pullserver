# Every node with the tag Environnement = prod.
@{
    'baseline::Environment' = @(
        @{ Name = 'APP_ENVIRONMENT'; Value = 'prod' }
    )
}
