# Sends a file in a field of a form, and returns the answer. Not exported.
function Send-DSCPullServerFile {
    param(
        [string]$Uri,
        [string]$Field,
        [string]$Path
    )
    # The full path: the .NET methods do not use the current folder of PowerShell.
    $file = Get-Item -LiteralPath $Path -ErrorAction Stop
    $headers = @{ Authorization = "$($script:DSCPullServerSession.AuthType) $($script:DSCPullServerSession.Token)" }
    if ($PSVersionTable.PSVersion.Major -ge 7) {
        return Invoke-RestMethod -Uri $Uri -Method Post -Headers $headers -Form @{ $Field = $file }
    }
    # Compatible with Windows PowerShell 5.1: multipart upload
    Add-Type -AssemblyName System.Net.Http
    $client = New-Object System.Net.Http.HttpClient
    $multipart = New-Object System.Net.Http.MultipartFormDataContent
    $fileStream = $null
    try {
        $fileStream = [System.IO.File]::OpenRead($file.FullName)
        $multipart.Add((New-Object System.Net.Http.StreamContent($fileStream)), $Field, $file.Name)
        foreach ($k in $headers.Keys) { $client.DefaultRequestHeaders.Add($k, $headers[$k]) }
        $response = $client.PostAsync($Uri, $multipart).Result
        $body = $response.Content.ReadAsStringAsync().Result
        if (-not $response.IsSuccessStatusCode) {
            throw "HTTP error $([int]$response.StatusCode) ($($response.StatusCode)): $body"
        }
        # As Invoke-RestMethod does with PowerShell 7.
        if ($response.Content.Headers.ContentType -and $response.Content.Headers.ContentType.MediaType -eq 'application/json') {
            return $body | ConvertFrom-Json
        }
        return $body
    } finally {
        if ($fileStream) { $fileStream.Dispose() }
        $multipart.Dispose()
        $client.Dispose()
    }
}

function Add-DSCPullServerModule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )
    if (-not $script:DSCPullServerSession.Token) {
        throw "Vous devez d'abord appeler Connect-DSCPullServer."
    }
    Send-DSCPullServerFile -Uri "$($script:DSCPullServerSession.ServerUrl)/api/v1/modules/upload" -Field 'nupkg' -Path $Path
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

# Removes one version of a module. -Version is needed when the server has several versions.
function Remove-DSCPullServerModule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ModuleName,
        [string]$Version
    )
    if (-not $script:DSCPullServerSession.Token) {
        throw "Vous devez d'abord appeler Connect-DSCPullServer."
    }
    $uri = "$($script:DSCPullServerSession.ServerUrl)/api/v1/modules"
    $headers = @{ Authorization = "$($script:DSCPullServerSession.AuthType) $($script:DSCPullServerSession.Token)" }
    # In a variable first: Windows PowerShell 5.1 gives the list as one object.
    $modules = Invoke-RestMethod -Uri $uri -Method Get -Headers $headers
    $found = @($modules | Where-Object { $_.name -eq $ModuleName -and (-not $Version -or $_.version -eq $Version) })
    if ($found.Count -eq 0) {
        throw "Module not found on the server: $("$ModuleName $Version".Trim())"
    }
    if ($found.Count -gt 1) {
        $versions = @($found | ForEach-Object { "$($_.name) $($_.version)" }) -join ', '
        throw "The server has several versions, nothing was removed: $versions. Choose one with -Version."
    }
    Invoke-RestMethod -Uri "$uri/delete?id=$($found[0].id)" -Method Delete -Headers $headers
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
    Send-DSCPullServerFile -Uri "$($script:DSCPullServerSession.ServerUrl)/api/v1/configuration_models" -Field 'mof_file' -Path $Path
}

# Removes the current version of a configuration. The old versions stay: their name is the
# one of the configuration with a date.
function Remove-DSCPullServerConfiguration {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ConfigurationName
    )
    if (-not $script:DSCPullServerSession.Token) {
        throw "Vous devez d'abord appeler Connect-DSCPullServer."
    }
    $uri = "$($script:DSCPullServerSession.ServerUrl)/api/v1/configuration_models"
    $headers = @{ Authorization = "$($script:DSCPullServerSession.AuthType) $($script:DSCPullServerSession.Token)" }
    # In a variable first: Windows PowerShell 5.1 gives the list as one object.
    $configurations = Invoke-RestMethod -Uri $uri -Method Get -Headers $headers
    $found = @($configurations | Where-Object { $_.name -eq $ConfigurationName })
    if ($found.Count -eq 0) {
        throw "Configuration not found on the server: $ConfigurationName"
    }
    if ($found.Count -gt 1) {
        throw "Several configurations have this name, nothing was removed: $(@($found | ForEach-Object { $_.name }) -join ', ')"
    }
    Invoke-RestMethod -Uri "${uri}?id=$($found[0].id)" -Method Delete -Headers $headers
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



Export-ModuleMember -Function Get-DSCPullServerAgent,Get-DSCPullServerReport,Connect-DSCPullServer,Test-DSCPullServerToken,Add-DSCPullServerModule,Get-DSCPullServerModule,Remove-DSCPullServerModule,Get-DSCPullServerConfiguration,Add-DSCPullServerConfiguration,Remove-DSCPullServerConfiguration,Convert-DSCPassword
