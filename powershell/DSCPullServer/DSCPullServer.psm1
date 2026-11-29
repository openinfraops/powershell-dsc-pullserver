function Add-DSCPullServerModule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )
        if (-not $script:DSCPullServerSession.Token) {
        throw "Vous devez d'abord appeler Connect-DSCPullServer."
    }
	$uri = "$($script:DSCPullServerSession.ServerUrl)/api/v1/modules/upload"
    $headers = @{ Authorization = "$($script:DSCPullServerSession.AuthType) $($script:DSCPullServerSession.Token)" }
    if ($PSVersionTable.PSVersion.Major -ge 7) {
        $file = Get-Item $Path
        $form = @{ file = $file }
        Invoke-RestMethod -Uri $uri -Method Post -Headers $headers -Form $form
    } else {
        # Compatible Windows PowerShell 5.1 : upload multipart
        Add-Type -AssemblyName System.Net.Http
        $client = New-Object System.Net.Http.HttpClient
        $multipart = New-Object System.Net.Http.MultipartFormDataContent
        $fileStream = [System.IO.File]::OpenRead($Path)
        $fileName = [System.IO.Path]::GetFileName($Path)
        $fileContent = New-Object System.Net.Http.StreamContent($fileStream)
        $multipart.Add($fileContent, 'file', $fileName)
        foreach ($k in $headers.Keys) { $client.DefaultRequestHeaders.Add($k, $headers[$k]) }
        try {
            $response = $client.PostAsync($uri, $multipart).Result
            if (-not $response.IsSuccessStatusCode) {
                $body = $response.Content.ReadAsStringAsync().Result
                throw "Erreur HTTP $($response.StatusCode): $body"
            }
            return $response.Content.ReadAsStringAsync().Result
        } finally {
            $fileStream.Dispose()
            $fileContent.Dispose()
            $multipart.Dispose()
            $client.Dispose()
        }
    }
}

function Get-DSCPullServerModule {
    [CmdletBinding()]
    param()
    if (-not $script:DSCPullServerSession.Token) {
           throw "Vous devez d'abord appeler Connect-DSCPullServer."
    }
        $uri = "$($script:DSCPullServerSession.ServerUrl)/api/v1/modules"
    $headers = @{ Authorization = "$($script:DSCPullServerSession.AuthType) $($script:DSCPullServerSession.Token)" }
    Invoke-RestMethod -Uri $uri -Method Get -Headers $headers
}

function Remove-DSCPullServerModule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ModuleName
    )
    if (-not $script:DSCPullServerSession.Token) {
            throw "Vous devez d'abord appeler Connect-DSCPullServer."
    }
        $uri = "$($script:DSCPullServerSession.ServerUrl)/api/v1/modules/delete?name=$ModuleName"
    $headers = @{ Authorization = "$($script:DSCPullServerSession.AuthType) $($script:DSCPullServerSession.Token)" }
    Invoke-RestMethod -Uri $uri -Method Delete -Headers $headers
}

# Fonctions pour gérer les configuration_models DSC
function Get-DSCPullServerConfiguration {
    [CmdletBinding()]
    param()
    if (-not $script:DSCPullServerSession.Token) {
        throw "Vous devez d'abord appeler Connect-DSCPullServer."
    }
    $uri = "$($script:DSCPullServerSession.ServerUrl)/api/v1/configuration_models"
    $headers = @{ Authorization = "$($script:DSCPullServerSession.AuthType) $($script:DSCPullServerSession.Token)" }
    Invoke-RestMethod -Uri $uri -Method Get -Headers $headers
}

function Add-DSCPullServerConfiguration {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )
    if (-not $script:DSCPullServerSession.Token) {
        throw "Vous devez d'abord appeler Connect-DSCPullServer."
    }
    $uri = "$($script:DSCPullServerSession.ServerUrl)/api/v1/configuration_models/upload"
    $headers = @{ Authorization = "$($script:DSCPullServerSession.AuthType) $($script:DSCPullServerSession.Token)" }
    if ($PSVersionTable.PSVersion.Major -ge 7) {
        $file = Get-Item $Path
        $form = @{ file = $file }
        Invoke-RestMethod -Uri $uri -Method Post -Headers $headers -Form $form
    } else {
        # Compatible Windows PowerShell 5.1 : upload multipart
        Add-Type -AssemblyName System.Net.Http
        $client = New-Object System.Net.Http.HttpClient
        $multipart = New-Object System.Net.Http.MultipartFormDataContent
        $fileStream = [System.IO.File]::OpenRead($Path)
        $fileName = [System.IO.Path]::GetFileName($Path)
        $fileContent = New-Object System.Net.Http.StreamContent($fileStream)
        $multipart.Add($fileContent, 'file', $fileName)
        foreach ($k in $headers.Keys) { $client.DefaultRequestHeaders.Add($k, $headers[$k]) }
        try {
            $response = $client.PostAsync($uri, $multipart).Result
            if (-not $response.IsSuccessStatusCode) {
                $body = $response.Content.ReadAsStringAsync().Result
                throw "Erreur HTTP $($response.StatusCode): $body"
            }
            return $response.Content.ReadAsStringAsync().Result
        } finally {
            $fileStream.Dispose()
            $fileContent.Dispose()
            $multipart.Dispose()
            $client.Dispose()
        }
    }
}

function Remove-DSCPullServerConfiguration {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ConfigurationName
    )
    if (-not $script:DSCPullServerSession.Token) {
        throw "Vous devez d'abord appeler Connect-DSCPullServer."
    }
    $uri = "$($script:DSCPullServerSession.ServerUrl)/api/v1/configuration_models/delete?name=$ConfigurationName"
    $headers = @{ Authorization = "$($script:DSCPullServerSession.AuthType) $($script:DSCPullServerSession.Token)" }
    Invoke-RestMethod -Uri $uri -Method Delete -Headers $headers
}

# Importe la gestion de session
. "$PSScriptRoot/DSCPullServer.Session.ps1"

function Get-DSCPullServerAgent {
    [CmdletBinding()]
    param(
        [string]$NodeName,
        [Nullable[bool]]$HasErrorLastReport,
        [string[]]$Tag
    )
    if (-not $script:DSCPullServerSession.Token) {
            throw "Vous devez d'abord appeler Connect-DSCPullServer."
    }
    $queryParts = @()
    if ($NodeName) {
        $queryParts += "node_name=$([System.Uri]::EscapeDataString($NodeName))"
    }
    if ($PSBoundParameters.ContainsKey('HasErrorLastReport')) {
        $queryParts += "has_error_last_report=$($HasErrorLastReport.ToString().ToLowerInvariant())"
    }
    foreach ($rawTag in $Tag) {
        if ([string]::IsNullOrWhiteSpace($rawTag) -or -not ($rawTag -match '^[^:]+:.+')) {
            throw "Le parametre -Tag doit etre au format key:value."
        }
        $queryParts += "tag=$([System.Uri]::EscapeDataString($rawTag))"
    }
    $queryString = $queryParts -join "&"
    if ($queryString) {
        $uri = "$($script:DSCPullServerSession.ServerUrl)/api/v1/agents?$queryString"
    } else {
        $uri = "$($script:DSCPullServerSession.ServerUrl)/api/v1/agents"
    }
    $authType = $script:DSCPullServerSession.AuthType
    Invoke-RestMethod -Uri $uri -Method GET -Headers @{ Authorization = "$authType $($script:DSCPullServerSession.Token)" }
}

function Get-DSCPullServerReport {
    [CmdletBinding()]
    param(
        [string]$AgentId
    )
    if (-not $AgentId) { throw "AgentId requis" }
    if (-not $script:DSCPullServerSession.Token) {
        throw "Vous devez d'abord appeler Connect-DSCPullServer."
    }
    $uri = "$($script:DSCPullServerSession.ServerUrl)/api/v1/agents/$AgentId/reports"
    $authType = $script:DSCPullServerSession.AuthType
    Invoke-RestMethod -Uri $uri -Method GET -Headers @{ Authorization = "$authType $($script:DSCPullServerSession.Token)" }
}

function Convert-DSCPassword {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Value,
        [Parameter(Mandatory = $true)][string]$PublicKeyPath
    )

    $ErrorActionPreference = 'Stop'

    if (-not (Test-Path -LiteralPath $PublicKeyPath -PathType Leaf)) {
        throw "Public key certificate not found: $PublicKeyPath"
    }

    # Charge le certificat public (seule la clé publique est nécessaire pour chiffrer).
    try {
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($PublicKeyPath)
    } catch {
        throw "Failed to load the public certificate '$PublicKeyPath': $($_.Exception.Message)"
    }

    # Chiffre via CMS.
    try {
        $protected = Protect-CmsMessage -To $cert -Content $Value
    } catch {
        throw "Protect-CmsMessage failed (is '$PublicKeyPath' a valid certificate?): $($_.Exception.Message)"
    }

    # Compacte le bloc CMS sur UNE SEULE LIGNE en CONSERVANT les marqueurs
    # -----BEGIN/END CMS-----. Unprotect-CmsMessage ne déchiffre pas un base64
    # sans marqueurs (vérifié). Sortie prête à coller dans un PSD1 entre quotes : '...'
    $singleLine = ($protected -replace "`r`n", " " -replace "`n", " " -replace "`r", " ") -replace "\s+", " "

    return "[Encrypted]$singleLine"
}



Export-ModuleMember -Function Get-DSCPullServerAgent,Get-DSCPullServerReport,Connect-DSCPullServer,Add-DSCPullServerModule,Get-DSCPullServerModule,Remove-DSCPullServerModule,Get-DSCPullServerConfiguration,Add-DSCPullServerConfiguration,Remove-DSCPullServerConfiguration,Convert-DSCPassword
