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
        # Compatible with Windows PowerShell 5.1: multipart upload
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
                throw "HTTP error $($response.StatusCode): $body"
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

# Functions to manage DSC configuration_models
# Lists all the versions of the configurations. The MOFs are left out, because together
# they can be very large: use -IncludeContent to get them in mof_file (base64).
function Get-DSCPullServerConfiguration {
    [CmdletBinding()]
    param(
        [switch]$IncludeContent
    )
    if (-not $script:DSCPullServerSession.Token) {
        throw "Vous devez d'abord appeler Connect-DSCPullServer."
    }
    $uri = "$($script:DSCPullServerSession.ServerUrl)/api/v1/configuration_models"
    $headers = @{ Authorization = "$($script:DSCPullServerSession.AuthType) $($script:DSCPullServerSession.Token)" }
    if (-not $IncludeContent) {
        return Invoke-RestMethod -Uri $uri -Method Get -Headers $headers
    }
    # The list is read once, then each version by its id: pages would shift, and hide some
    # versions, when the server publishes or deletes others meanwhile.
    $versions = Invoke-RestMethod -Uri $uri -Method Get -Headers $headers
    foreach ($version in $versions) {
        if ($version.PSObject.Properties['mof_file']) {
            $version # a server older than 2.0.1 returns the MOFs in the list
            continue
        }
        try {
            Invoke-RestMethod -Uri "$uri/$($version.id)" -Method Get -Headers $headers
        } catch {
            # Deleted since the list was read. Any other error stops: a part of the MOFs must
            # not be taken for all of them.
            if (-not $_.Exception.Response -or [int]$_.Exception.Response.StatusCode -ne 404) { throw }
        }
    }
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
        # Compatible with Windows PowerShell 5.1: multipart upload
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
                throw "HTTP error $($response.StatusCode): $body"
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

# Imports session management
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

    # Loads the public certificate (only the public key is needed to encrypt).
    try {
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($PublicKeyPath)
    } catch {
        throw "Failed to load the public certificate '$PublicKeyPath': $($_.Exception.Message)"
    }

    # Encrypts via CMS.
    try {
        $protected = Protect-CmsMessage -To $cert -Content $Value
    } catch {
        throw "Protect-CmsMessage failed (is '$PublicKeyPath' a valid certificate?): $($_.Exception.Message)"
    }

    # Compacts the CMS block onto a SINGLE LINE while PRESERVING the markers
    # -----BEGIN/END CMS-----. Unprotect-CmsMessage does not decrypt a base64
    # without markers (verified). Output is ready to paste into a PSD1 between quotes: '...'
    $singleLine = ($protected -replace "`r`n", " " -replace "`n", " " -replace "`r", " ") -replace "\s+", " "

    return "[Encrypted]$singleLine"
}



Export-ModuleMember -Function Get-DSCPullServerAgent,Get-DSCPullServerReport,Connect-DSCPullServer,Add-DSCPullServerModule,Get-DSCPullServerModule,Remove-DSCPullServerModule,Get-DSCPullServerConfiguration,Add-DSCPullServerConfiguration,Remove-DSCPullServerConfiguration,Convert-DSCPassword
