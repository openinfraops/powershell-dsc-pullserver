function Test-DSCPullServerToken {
    [CmdletBinding()]
    param()
    if (-not $script:DSCPullServerSession.Token) {
        Write-Host "No token is stored."
        return $false
    }
    $headers = @{ Authorization = "$($script:DSCPullServerSession.AuthType) $($script:DSCPullServerSession.Token)" }
    # /api/v1/my only answers a console session: an API token is tested with another route.
    $route = if ($script:DSCPullServerSession.AuthType -eq 'Token') { 'about' } else { 'my' }
    try {
        $resp = Invoke-RestMethod -Uri "$($script:DSCPullServerSession.ServerUrl)/api/v1/$route" -Headers $headers -Method GET -Verbose:$true
        if ($route -eq 'my') { Write-Host "Token valid for user $($resp.email)" } else { Write-Host "Token valid" }
        return $true
    } catch {
        Write-Host "Invalid or expired token: $($_.Exception.Message) $($_.ErrorDetails.Message)"
        return $false
    }
}
# Stores the current session in a module variable
$script:DSCPullServerSession = @{}

function Connect-DSCPullServer {
    [CmdletBinding()]
    param(
        [string]$ServerUrl = 'http://localhost:8080',
        [string]$Token,
        [System.Management.Automation.PSCredential]$Credential
    )
    if ($Token) {
        $script:DSCPullServerSession = @{ ServerUrl = $ServerUrl; Token = $Token; AuthType = 'Token' }
    } elseif ($Credential) {
        $body = @{ username = $Credential.UserName; password = $Credential.GetNetworkCredential().Password } | ConvertTo-Json
        $invokeParams = @{
            Uri             = "$ServerUrl/api/v1/login"
            Method          = 'POST'
            ContentType     = 'application/json'
            Body            = $body
            SessionVariable = 'webSession'
        }
        if ($PSVersionTable.PSVersion.Major -lt 6) {
            $invokeParams['UseBasicParsing'] = $true
        }
        $resp = Invoke-WebRequest @invokeParams
        $jwtToken = $null

        if ($webSession -and $webSession.Cookies) {
            try {
                $cookie = $webSession.Cookies.GetCookies($ServerUrl) | Where-Object { $_.Name -eq 'jwt_token' } | Select-Object -First 1
                if ($cookie) {
                    $jwtToken = $cookie.Value
                }
            } catch {
                # Fallback handled below via Set-Cookie header parsing.
            }
        }

        if (-not $jwtToken) {
            $setCookie = $resp.Headers['Set-Cookie']
            if ($setCookie -match 'jwt_token=([^;]+)') {
                $jwtToken = $matches[1]
            }
        }

        if ($jwtToken) {
            $script:DSCPullServerSession = @{ ServerUrl = $ServerUrl; Token = $jwtToken; AuthType = 'Bearer' }
            return $true
        }

        throw "Authentication failed: no JWT token received."
    } else {
        throw "You must provide either -Token or -Credential."
    }
}

Export-ModuleMember -Function Connect-DSCPullServer
