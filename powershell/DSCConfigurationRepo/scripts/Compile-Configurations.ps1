[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$SourcePath,
    [Parameter(Mandatory = $true)][string]$OutputPath,
    [string]$NodeContextPath = '',
    [string]$ConfigurationNamesJson = '',
    [string]$PublicKeyPath = ''
)

$ErrorActionPreference = 'Stop'
Import-Module PSDesiredStateConfiguration -ErrorAction Stop

function ConvertTo-Hashtable {
    param([Parameter(ValueFromPipeline = $true)]$InputObject)

    process {
        if ($null -eq $InputObject) {
            return $null
        }
        if ($InputObject -is [System.Collections.IDictionary]) {
            $result = @{}
            foreach ($key in $InputObject.Keys) {
                $result[$key] = ConvertTo-Hashtable $InputObject[$key]
            }
            return $result
        }
        if ($InputObject -is [string]) {
            return $InputObject
        }
        if ($InputObject -is [pscustomobject]) {
            $result = @{}
            foreach ($property in $InputObject.PSObject.Properties) {
                $result[$property.Name] = ConvertTo-Hashtable $property.Value
            }
            return $result
        }
        if ($InputObject -is [array]) {
            return ,@($InputObject | ForEach-Object { ConvertTo-Hashtable $_ })
        }
        return $InputObject
    }
}

# Convertit le certificat du nœud (DER base64, stocké en base) en fichier .cer
# temporaire utilisable comme CertificateFile dans le ConfigurationData DSC.
# Retourne le chemin, ou $null si le DER est absent/illisible.
function ConvertTo-NodeCertificateFile {
    param([string]$CertificateDER)

    if ([string]::IsNullOrWhiteSpace($CertificateDER)) {
        return $null
    }
    try {
        $bytes = [Convert]::FromBase64String($CertificateDER.Trim())
        $path = Join-Path ([System.IO.Path]::GetTempPath()) ('dsc-node-cert-' + [guid]::NewGuid().ToString('N') + '.cer')
        [System.IO.File]::WriteAllBytes($path, $bytes)
        return $path
    } catch {
        Write-Warning "Failed to decode node certificate DER: $($_.Exception.Message)"
        return $null
    }
}

# Vérifie qu'un .cer est utilisable par DSC pour chiffrer un [PSCredential] dans
# le MOF. DSC exige un certificat RSA portant l'EKU « Chiffrement des documents »
# (1.3.6.1.4.1.311.80.1). Retourne $true/$false. Si $false, le credential sera
# ignoré (accès anonyme) plutôt que de faire échouer la compilation.
function Test-CertificateForDSCEncryption {
    param([string]$CertificateFile)

    if ([string]::IsNullOrWhiteSpace($CertificateFile) -or -not (Test-Path -LiteralPath $CertificateFile -PathType Leaf)) {
        return $false
    }
    try {
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($CertificateFile)
        # 1.2.840.113549.1.1.1 = rsaEncryption. Seul RSA convient au chiffrement
        # CMS par transport de clé utilisé par DSC.
        if ($cert.PublicKey.Oid.Value -ne '1.2.840.113549.1.1.1') {
            Write-Warning "Node certificate is not RSA; cannot encrypt DSC credentials."
            return $false
        }
        $hasDocEnc = $false
        foreach ($ext in $cert.Extensions) {
            if ($ext.Oid.Value -eq '2.5.29.37') {
                $eku = [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]$ext
                foreach ($oid in $eku.EnhancedKeyUsages) {
                    if ($oid.Value -eq '1.3.6.1.4.1.311.80.1') {
                        $hasDocEnc = $true
                    }
                }
            }
        }
        if (-not $hasDocEnc) {
            Write-Warning "Node certificate lacks the Document Encryption EKU (1.3.6.1.4.1.311.80.1); DSC cannot encrypt credentials with it."
            return $false
        }
        # KeyUsage : DSC exige « Chiffrement des données OU Chiffrement de la clé »
        # (DataEncipherment/KeyEncipherment). Un certificat avec seulement
        # DigitalSignature (0x80) passe RSA+EKU mais fait ÉCHOUER la compilation :
        # "Impossible d'utiliser le certificat ... pour le chiffrement". On rejette
        # donc aussi les certificats dont l'extension KeyUsage est absente (choix
        # conservateur : credential ignoré -> accès anonyme plutôt qu'échec).
        $encMask = [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyEncipherment -bor `
            [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DataEncipherment
        $hasEncipher = $false
        foreach ($ext in $cert.Extensions) {
            if ($ext.Oid.Value -eq '2.5.29.15') {
                $ku = [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]$ext
                if (([int]$ku.KeyUsages -band [int]$encMask) -ne 0) {
                    $hasEncipher = $true
                }
            }
        }
        if (-not $hasEncipher) {
            Write-Warning "Node certificate lacks a KeyUsage allowing data/key encipherment; DSC cannot encrypt credentials with it."
            return $false
        }
        return $true
    } catch {
        Write-Warning "Failed to load node certificate for DSC encryption: $($_.Exception.Message)"
        return $false
    }
}

# Supprime les propriétés Username/Password des entrées de ressources (paires de
# credentials) quand aucun certificat utilisable n'est disponible, afin que la
# configuration ne tente pas d'injecter un [PSCredential] que DSC ne pourrait pas
# chiffrer. On ne retire le couple que si les DEUX clés sont présentes (sinon le
# garde-fou de la configuration gère déjà le cas). Les valeurs peuvent être des
# chaînes ou des SecureString (après Resolve-SecretValues) : on ne teste que la
# présence des clés, pas le type.
function Remove-CredentialProperties {
    param([System.Collections.IDictionary]$Data)

    foreach ($key in @($Data.Keys)) {
        $value = $Data[$key]
        if ($value -is [System.Collections.IDictionary]) {
            if ($value.Contains('Username') -and $value.Contains('Password')) {
                $value.Remove('Username')
                $value.Remove('Password')
            }
            Remove-CredentialProperties -Data $value
        } elseif ($value -is [array]) {
            foreach ($item in $value) {
                if ($item -is [System.Collections.IDictionary]) {
                    if ($item.Contains('Username') -and $item.Contains('Password')) {
                        $item.Remove('Username')
                        $item.Remove('Password')
                    }
                    Remove-CredentialProperties -Data $item
                }
            }
        }
    }
}

function Resolve-SecretCertificate {
    param(
        [string]$Thumbprint,
        [string]$PublicKeyPath
    )

    # L'empreinte est fournie soit via DSC_SECRET_CERT_THUMBPRINT, soit déduite
    # du certificat public passé par -PublicKeyPath.
    if ([string]::IsNullOrWhiteSpace($Thumbprint) -and -not [string]::IsNullOrWhiteSpace($PublicKeyPath) -and (Test-Path -LiteralPath $PublicKeyPath -PathType Leaf)) {
        try {
            $publicCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($PublicKeyPath)
            if (-not [string]::IsNullOrWhiteSpace($publicCert.Thumbprint)) {
                $Thumbprint = $publicCert.Thumbprint
            }
        } catch {
            Write-Warning "Unable to load public certificate '$PublicKeyPath': $($_.Exception.Message)"
        }
    }

    if ([string]::IsNullOrWhiteSpace($Thumbprint)) {
        return $null
    }

    $match = Get-ChildItem -LiteralPath 'Cert:\LocalMachine\My' |
        Where-Object { [string]::Equals($_.Thumbprint, $Thumbprint, [System.StringComparison]::OrdinalIgnoreCase) } |
        Select-Object -First 1
    if ($match -and $match.HasPrivateKey) {
        return $match
    }
    return $null
}

function ConvertFrom-EncryptedValue {
    param([Parameter(Mandatory = $true)][string]$Value)

    if (-not $script:SecretCertificate) {
        throw "Encountered an [Encrypted] secret value but no secret-encryption certificate is available. Run 'init-secret-key' on the pull server, then set 'secret_certificate_file' and 'secret_certificate_thumbprint' in config.json (dsc_pullserver section), and recompile."
    }
    try {
        $plain = Unprotect-CmsMessage -To $script:SecretCertificate -Content $Value
    } catch {
        throw "Failed to decrypt [Encrypted] value with certificate thumbprint '$($script:SecretCertThumbprint)': $($_.Exception.Message). The value was likely encrypted with a previous key; re-encrypt it with the current public certificate (Convert-DSCPassword)."
    }
    return (ConvertTo-SecureString -String $plain -AsPlainText -Force)
}

function Resolve-SecretValues {
    param($InputObject)

    if ($InputObject -is [string]) {
        if ($InputObject.StartsWith('[Encrypted]')) {
            $cipher = $InputObject.Substring('[Encrypted]'.Length)
            if ([string]::IsNullOrWhiteSpace($cipher)) {
                throw '[Encrypted] secret value is empty.'
            }
            return (ConvertFrom-EncryptedValue -Value $cipher)
        }
        return $InputObject
    }
    if ($InputObject -is [System.Collections.IDictionary]) {
        $result = @{}
        foreach ($key in $InputObject.Keys) {
            $result[$key] = Resolve-SecretValues $InputObject[$key]
        }
        return $result
    }
    if ($InputObject -is [pscustomobject]) {
        $result = @{}
        foreach ($property in $InputObject.PSObject.Properties) {
            $result[$property.Name] = Resolve-SecretValues $property.Value
        }
        return $result
    }
    if ($InputObject -is [array]) {
        return ,@($InputObject | ForEach-Object { Resolve-SecretValues $_ })
    }
    return $InputObject
}

# Résout le certificat de déchiffrement des secrets [Encrypted] :
#   - priorité à l'empreinte reçue via DSC_SECRET_CERT_THUMBPRINT ;
#   - sinon déduite du certificat public passé via -PublicKeyPath.
# Le certificat privé correspondant doit être installé dans le magasin
# LocalMachine "My" (c'est ainsi que l'installe 'init-secret-key').
$secretThumbprint = if ([string]::IsNullOrWhiteSpace($env:DSC_SECRET_CERT_THUMBPRINT)) { '' } else { $env:DSC_SECRET_CERT_THUMBPRINT.Trim() }
$script:SecretCertificate = Resolve-SecretCertificate -Thumbprint $secretThumbprint -PublicKeyPath $PublicKeyPath
$script:SecretCertThumbprint = if ($script:SecretCertificate) { $script:SecretCertificate.Thumbprint } else { '' }
if (-not $script:SecretCertificate) {
    Write-Warning "No secret-encryption certificate found (thumbprint DSC_SECRET_CERT_THUMBPRINT='$secretThumbprint', -PublicKeyPath='$PublicKeyPath'). [Encrypted] values will fail compilation; plaintext values are left unchanged."
}

$sourceRoot = (Resolve-Path -LiteralPath $SourcePath).Path
$outputRoot = [System.IO.Path]::GetFullPath($OutputPath)
New-Item -ItemType Directory -Path $outputRoot -Force | Out-Null
$nodeContext = [pscustomobject]@{ node_name = ''; configuration_names = @(); tags = @{} }
$hasNodeContext = -not [string]::IsNullOrWhiteSpace($NodeContextPath)
if ($hasNodeContext) {
    $nodeContext = ConvertTo-Hashtable (Get-Content -LiteralPath $NodeContextPath -Raw | ConvertFrom-Json)
}
$nodeName = [string]$nodeContext.node_name
$requestedNames = @($nodeContext.configuration_names)
if (-not [string]::IsNullOrWhiteSpace($ConfigurationNamesJson)) {
    $parsedNames = ConvertFrom-Json -InputObject $ConfigurationNamesJson
    if ($parsedNames -isnot [array]) {
        throw 'ConfigurationNamesJson must be a JSON array of strings.'
    }
    $requestedNames = @()
    foreach ($requestedName in $parsedNames) {
        if ($requestedName -isnot [string]) {
            throw 'ConfigurationNamesJson must be a JSON array of strings.'
        }
        $requestedNames += $requestedName
    }
}
$nodeTags = $nodeContext.tags

function Test-ManifestMatch {
    param([System.Collections.IDictionary]$Match, [System.Collections.IDictionary]$Tags)

    foreach ($key in $Match.Keys) {
        if (-not $Tags.ContainsKey([string]$key)) {
            return $false
        }
        $expectedValues = @($Match[$key] | ForEach-Object { [string]$_ })
        $actualValues = @($Tags[$key] | ForEach-Object { [string]$_ })
        if (-not (@($expectedValues | Where-Object { $actualValues -contains $_ }).Count)) {
            return $false
        }
    }
    return $true
}

function Merge-ConfigurationData {
    param([System.Collections.IDictionary]$Target, [System.Collections.IDictionary]$Overlay)

    foreach ($key in $Overlay.Keys) {
        $incoming = $Overlay[$key]
        if ([string]$key -match '^[^:]+::[^:]+$') {
            $currentResources = [ordered]@{}
            if ($Target[$key] -is [System.Collections.IDictionary]) {
                foreach ($resourceKey in $Target[$key].Keys) {
                    $currentResources[$resourceKey] = $Target[$key][$resourceKey]
                }
            } elseif ($Target[$key] -is [array]) {
                foreach ($resource in $Target[$key]) {
                    if (-not $resource.Name) { throw "Resource entry under '$key' must define Name." }
                    $currentResources[[string]$resource.Name] = $resource
                }
            }

            $incomingResources = [ordered]@{}
            if ($incoming -is [System.Collections.IDictionary]) {
                foreach ($resourceKey in $incoming.Keys) {
                    $incomingResources[$resourceKey] = $incoming[$resourceKey]
                }
            } elseif ($incoming -is [array]) {
                foreach ($resource in $incoming) {
                    if (-not $resource.Name) { throw "Resource entry under '$key' must define Name." }
                    $incomingResources[[string]$resource.Name] = $resource
                }
            } else {
                throw "Resource group '$key' must be an array or a dictionary."
            }

            foreach ($resourceKey in $incomingResources.Keys) {
                $currentResources[$resourceKey] = $incomingResources[$resourceKey]
            }
            $Target[$key] = $currentResources
            continue
        }
        if ($incoming -is [System.Collections.IDictionary] -and $Target[$key] -is [System.Collections.IDictionary]) {
            Merge-ConfigurationData -Target $Target[$key] -Overlay $incoming
            continue
        }
        $Target[$key] = $incoming
    }
}

function Get-LegacyTagValue {
    param([System.Collections.IDictionary]$Tags, [string[]]$Names)
    foreach ($name in $Names) {
        foreach ($key in $Tags.Keys) {
            if ([string]::Equals([string]$key, $name, [System.StringComparison]::OrdinalIgnoreCase)) {
                $values = [System.Collections.Generic.List[string]]::new()
                foreach ($value in @($Tags[$key])) {
                    Add-LegacyTagScalarValues -InputObject $value -Values $values
                }
                return @($values | Select-Object -Unique)
            }
        }
    }
    return @()
}

function Add-LegacyTagScalarValues {
    param($InputObject, [System.Collections.Generic.List[string]]$Values)

    if ($null -eq $InputObject) {
        return
    }
    if ($InputObject -is [System.Collections.IDictionary]) {
        foreach ($value in $InputObject.Values) {
            Add-LegacyTagScalarValues -InputObject $value -Values $Values
        }
        return
    }
    if ($InputObject -is [array]) {
        foreach ($value in $InputObject) {
            Add-LegacyTagScalarValues -InputObject $value -Values $Values
        }
        return
    }
    $text = ([string]$InputObject).Trim()
    if ($text) {
        $Values.Add($text)
    }
}

function Merge-LegacyDefinitionFile {
    param([System.Collections.IDictionary]$Merged, [string]$Path)
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        Write-Host "Loading PSD1: $Path"
        $definition = Import-PowerShellDataFile -LiteralPath $Path
        Merge-ConfigurationData -Target $Merged -Overlay $definition
    } else {
        Write-Host "PSD1 not found (optional): $Path"
    }
}

function Invoke-LegacyDSCCompilation {
    param(
        [string]$DefinitionsRoot,
        [string]$ConfigurationsRoot,
        [string]$NodeName,
        [System.Collections.IDictionary]$Tags,
        [string]$CertificateDER,
        [string]$OutputPath
    )

    if ([string]::IsNullOrWhiteSpace($NodeName)) {
        throw 'The legacy dsc-config layout requires node_name in the node context.'
    }
    $os = Get-LegacyTagValue -Tags $Tags -Names @('OS', 'OperatingSystem') | Select-Object -First 1
    $environment = Get-LegacyTagValue -Tags $Tags -Names @('Environnement', 'Environment') | Select-Object -First 1
    $application = Get-LegacyTagValue -Tags $Tags -Names @('Application') | Select-Object -First 1
    $component = Get-LegacyTagValue -Tags $Tags -Names @('Composant', 'Component') | Select-Object -First 1
    $hostgroups = @(Get-LegacyTagValue -Tags $Tags -Names @('Hostgroup', 'HostGroup', 'Hostgroups') | ForEach-Object { $_ -split '[,;]' } | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
    Write-Host "Node '$NodeName' selectors: OS='$os'; Environment='$environment'; Application='$application'; Component='$component'; Hostgroups='$($hostgroups -join ',')'"

    $definitionPaths = [System.Collections.Generic.List[string]]::new()
    if ($os) { $definitionPaths.Add((Join-Path $DefinitionsRoot (Join-Path 'os' ($os + '.psd1')))) }
    if ($environment) { $definitionPaths.Add((Join-Path $DefinitionsRoot (Join-Path 'environnement' ($environment + '.psd1')))) }
    foreach ($hostgroup in $hostgroups) {
        $definitionPaths.Add((Join-Path $DefinitionsRoot (Join-Path 'hostgroup' ($hostgroup + '.psd1'))))
    }
    if ($application) {
        $definitionPaths.Add((Join-Path $DefinitionsRoot (Join-Path 'application' ($application + '.psd1'))))
        if ($component) {
            $definitionPaths.Add((Join-Path $DefinitionsRoot (Join-Path (Join-Path 'application' $application) ($component + '.psd1'))))
        }
    }
    $definitionPaths.Add((Join-Path $DefinitionsRoot (Join-Path 'node' ($NodeName + '.psd1'))))

    $merged = [ordered]@{}
    foreach ($definitionPath in $definitionPaths) {
        Merge-LegacyDefinitionFile -Merged $merged -Path $definitionPath
    }
    if ($merged.Count -eq 0) {
        Write-Warning "No legacy definitions found for '$NodeName'; skipping this node."
        return
    }
    $merged = Resolve-SecretValues $merged

    foreach ($moduleFile in Get-ChildItem -LiteralPath $ConfigurationsRoot -Filter '*.psm1' -File) {
        Write-Host "Loading PSM1: $($moduleFile.FullName)"
        Import-Module -Name $moduleFile.FullName -Force -ErrorAction Stop
    }
    foreach ($configurationFunction in @($merged.Keys | ForEach-Object { ([string]$_).Split('::')[0] } | Select-Object -Unique)) {
        if (-not (Get-Command -Name $configurationFunction -CommandType Configuration -ErrorAction SilentlyContinue)) {
            throw "Legacy DSC Configuration '$configurationFunction' was not found in configurations/*.psm1."
        }
    }

    Configuration NodeDefinition {
        param([string]$NodeName, [System.Collections.IDictionary]$Configurations)
        Import-DscResource -ModuleName PSDesiredStateConfiguration
        Node $NodeName {
            foreach ($functionName in @($Configurations.Keys | ForEach-Object { ([string]$_).Split('::')[0] } | Select-Object -Unique)) {
                $configurationCommand = Get-Command -Name $functionName -CommandType Configuration -ErrorAction Stop
                & $configurationCommand -nodename $NodeName -configurations $Configurations
            }
        }
    }

    $nodeOutput = Join-Path $OutputPath $NodeName
    New-Item -ItemType Directory -Path $nodeOutput -Force | Out-Null

    # Certificat du nœud → CertificateFile (chiffrement des credentials dans le
    # MOF). Si aucun certificat utilisable, on retire les credentials pour éviter
    # un échec de compilation (accès anonyme, conformément au choix « ignorer le
    # credential »).
    $certFile = ConvertTo-NodeCertificateFile -CertificateDER $CertificateDER
    $configData = $null
    if ($certFile) {
        if (Test-CertificateForDSCEncryption -CertificateFile $certFile) {
            $configData = @{ AllNodes = @(@{ NodeName = $NodeName; CertificateFile = $certFile }) }
        } else {
            Write-Warning "Node certificate for '$NodeName' is unusable for DSC encryption; credentials will be ignored (anonymous access)."
            Remove-CredentialProperties -Data $merged
            Remove-Item -LiteralPath $certFile -Force -ErrorAction SilentlyContinue
            $certFile = $null
        }
    } else {
        Write-Warning "No node certificate stored for '$NodeName'; credentials will be ignored (anonymous access)."
        Remove-CredentialProperties -Data $merged
    }

    if ($configData) {
        NodeDefinition -NodeName $NodeName -Configurations $merged -OutputPath $nodeOutput -ConfigurationData $configData
    } else {
        NodeDefinition -NodeName $NodeName -Configurations $merged -OutputPath $nodeOutput
    }
    $mofFiles = @(Get-ChildItem -LiteralPath $nodeOutput -Filter '*.mof' -File -Recurse)
    if ($mofFiles.Count -ne 1) {
        throw "Legacy compiler must generate exactly one MOF for '$NodeName'; found $($mofFiles.Count)."
    }
    Move-Item -LiteralPath $mofFiles[0].FullName -Destination (Join-Path $OutputPath ($NodeName + '.mof')) -Force

    if ($certFile) {
        Remove-Item -LiteralPath $certFile -Force -ErrorAction SilentlyContinue
    }
}

$legacyRoot = ''
if (Test-Path -LiteralPath (Join-Path $sourceRoot 'configs/definitions') -PathType Container) {
    $legacyRoot = Join-Path $sourceRoot 'configs'
} elseif (Test-Path -LiteralPath (Join-Path $sourceRoot 'definitions') -PathType Container) {
    $legacyRoot = $sourceRoot
}
# Cumul des échecs de compilation par nœud / par configuration. Un échec
# isolé ne doit pas faire échouer toute la compilation (le scheduler compile
# plusieurs nœuds à la fois) : on journalise et on continue, puis on résume.
$compileFailures = 0
if ($legacyRoot) {
    if ($nodeContext.nodes) {
        foreach ($node in $nodeContext.nodes) {
            $currentNodeName = [string]$node.node_name
            try {
                Invoke-LegacyDSCCompilation -DefinitionsRoot (Join-Path $legacyRoot 'definitions') -ConfigurationsRoot (Join-Path $legacyRoot 'configurations') -NodeName $currentNodeName -Tags $node.tags -CertificateDER ([string]$node.certificate_der) -OutputPath $outputRoot
            } catch {
                $compileFailures++
                Write-Warning "Compilation failed for node '$currentNodeName': $($_.Exception.Message)"
            }
        }
    } else {
        $currentNodeName = [string]$nodeName
        try {
            Invoke-LegacyDSCCompilation -DefinitionsRoot (Join-Path $legacyRoot 'definitions') -ConfigurationsRoot (Join-Path $legacyRoot 'configurations') -NodeName $currentNodeName -Tags $nodeTags -CertificateDER ([string]$nodeContext.certificate_der) -OutputPath $outputRoot
        } catch {
            $compileFailures++
            Write-Warning "Compilation failed for node '$currentNodeName': $($_.Exception.Message)"
        }
    }
    if ($compileFailures -gt 0) {
        Write-Warning "Legacy compilation completed with $compileFailures node(s) failing. Review the warnings above."
    }
    return
}

$manifests = @(Get-ChildItem -LiteralPath (Join-Path $sourceRoot 'configurations') -Filter '*.psd1' -File -Recurse | ForEach-Object {
    Write-Host "Loading PSD1 manifest: $($_.FullName)"
    $manifest = Import-PowerShellDataFile -LiteralPath $_.FullName
    if ([string]::IsNullOrWhiteSpace([string]$manifest.Name) -or
        [string]::IsNullOrWhiteSpace([string]$manifest.Configuration) -or
        [string]::IsNullOrWhiteSpace([string]$manifest.Module)) {
        throw "Manifest must define Name, Configuration, and Module: $($_.FullName)"
    }
    [pscustomobject]@{
        Name = [string]$manifest.Name
        ConfigurationName = if ($manifest.ConfigurationName) { [string]$manifest.ConfigurationName } else { [string]$manifest.Name }
        Priority = if ($null -ne $manifest.Priority) { [int]$manifest.Priority } else { 100 }
        Configuration = [string]$manifest.Configuration
        Module = [string]$manifest.Module
        RequiredModules = @($manifest.RequiredModules)
        Parameters = if ($manifest.Parameters) { $manifest.Parameters } else { @{} }
        Match = if ($manifest.Match) { $manifest.Match } else { @{} }
        ManifestPath = $_.FullName
    }
})

$configurationNames = @($requestedNames | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Select-Object -Unique)
if ($hasNodeContext -and $configurationNames.Count -eq 0 -and -not [string]::IsNullOrWhiteSpace($nodeName)) {
    $configurationNames = @($nodeName)
}
if ($configurationNames.Count -eq 0) {
    $configurationNames = @($manifests.ConfigurationName | Select-Object -Unique)
}

# Certificat du nœud → CertificateFile pour le chiffrement des credentials du MOF
# (chemin manifest). Si aucun certificat utilisable, on retire les credentials.
$manifestCertFile = ConvertTo-NodeCertificateFile -CertificateDER ([string]$nodeContext.certificate_der)
$manifestConfigData = $null
if ($manifestCertFile -and -not [string]::IsNullOrWhiteSpace($nodeName)) {
    if (Test-CertificateForDSCEncryption -CertificateFile $manifestCertFile) {
        $manifestConfigData = @{ AllNodes = @(@{ NodeName = $nodeName; CertificateFile = $manifestCertFile }) }
    } else {
        Write-Warning "Node certificate for '$nodeName' is unusable for DSC encryption; credentials will be ignored (anonymous access)."
        Remove-Item -LiteralPath $manifestCertFile -Force -ErrorAction SilentlyContinue
        $manifestCertFile = $null
    }
}
if (-not $manifestConfigData) {
    if ($manifestCertFile) {
        Remove-Item -LiteralPath $manifestCertFile -Force -ErrorAction SilentlyContinue
        $manifestCertFile = $null
    }
    if (-not [string]::IsNullOrWhiteSpace($nodeName)) {
        Write-Warning "No usable node certificate for '$nodeName'; credentials will be ignored (anonymous access)."
    }
}

foreach ($configurationName in $configurationNames) {
    $selected = @($manifests | Where-Object {
        $_.ConfigurationName -eq $configurationName -and
        $(if ($hasNodeContext) { Test-ManifestMatch -Match $_.Match -Tags $nodeTags } else { $_.Match.Count -eq 0 })
    } | Sort-Object Priority, Name)
    if ($selected.Count -eq 0) {
        if ($hasNodeContext) {
            $compileFailures++
            Write-Warning "No manifests match configuration '$configurationName' and the node tags."
        }
        continue
    }
    try {
        $configurationFunction = $selected[0].Configuration
        if (@($selected | Where-Object { $_.Configuration -ne $configurationFunction -or $_.Module -ne $selected[0].Module }).Count -gt 0) {
            throw "Manifests selected for '$configurationName' must use the same Configuration function and module."
        }
        $mergedParameters = @{}
        foreach ($item in $selected) {
            Merge-ConfigurationData -Target $mergedParameters -Overlay $item.Parameters
        }

        $modulePath = Join-Path $sourceRoot (Join-Path 'modules' $selected[0].Module)
        if (-not (Test-Path -LiteralPath $modulePath -PathType Leaf)) {
            throw "Configuration module not found: $modulePath"
        }
        foreach ($requiredModule in $selected.RequiredModules | Select-Object -Unique) {
            Write-Host "Loading required DSC module: $requiredModule"
            Import-Module -Name $requiredModule -ErrorAction Stop
        }
        Write-Host "Loading PSM1: $modulePath"
        Import-Module -Name $modulePath -Force -ErrorAction Stop
        $command = Get-Command -Name $configurationFunction -ErrorAction SilentlyContinue
        if (-not $command) {
            throw "Configuration function '$configurationFunction' was not loaded from the selected modules"
        }
        if (-not [string]::IsNullOrWhiteSpace($nodeName) -and $mergedParameters.ContainsKey('NodeName')) {
            $mergedParameters['NodeName'] = $nodeName
        }
        $mergedParameters = Resolve-SecretValues $mergedParameters

        $targetPath = Join-Path $outputRoot $configurationName
        New-Item -ItemType Directory -Path $targetPath -Force | Out-Null
        if (-not $manifestConfigData) {
            Remove-CredentialProperties -Data $mergedParameters
        }
        if ($manifestConfigData) {
            & $command -OutputPath $targetPath -ConfigurationData $manifestConfigData @mergedParameters
        } else {
            & $command -OutputPath $targetPath @mergedParameters
        }
        $generatedMofs = @(Get-ChildItem -LiteralPath $targetPath -Filter '*.mof' -File -Recurse)
        if ($generatedMofs.Count -ne 1) {
            throw "Configuration '$configurationName' must generate exactly one MOF; found $($generatedMofs.Count)"
        }
        Move-Item -LiteralPath $generatedMofs[0].FullName -Destination (Join-Path $outputRoot ($configurationName + '.mof')) -Force
    } catch {
        $compileFailures++
        Write-Warning "Compilation failed for configuration '$configurationName': $($_.Exception.Message)"
    }
}

if ($compileFailures -gt 0) {
    Write-Warning "Compilation completed with $compileFailures configuration(s) failing. Review the warnings above."
}

if ($manifestCertFile) {
    Remove-Item -LiteralPath $manifestCertFile -Force -ErrorAction SilentlyContinue
}