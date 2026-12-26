# agent-certificate.ps1 - put the agent certificate in LocalMachine\My, or remove it.
# The LCM decrypts the credentials of a MOF with a certificate of that store. The key
# goes to a CSP container: the LCM cannot use a CNG key. It is not exportable.
# Arguments (allow-listed by psrun), one of:
#   -ImportFile <path>    JSON file written by the agent in its protected directory:
#                         Certificate (DER) and the RSA parameters, all in base64.
#                         The agent deletes it.
#   -Remove <thumbprint>  remove the certificate and its key
# Importing a certificate that is already there with a key that works changes nothing.
# Output: {"Status":"OK"} and exit code 0. On error the message on stderr, exit code 1.
param(
    [string]$ImportFile,
    [string]$Remove
)
$ErrorActionPreference = 'Stop'
$prefix = 'DscAgent-'

# Test-Key reports whether the key of the stored certificate decrypts what its public
# key encrypts.
function Test-Key($cert) {
    try {
        $clear = [Text.Encoding]::ASCII.GetBytes('dsc-agent')
        $secret = $cert.PublicKey.Key.Encrypt($clear, $false)
        return ([Text.Encoding]::ASCII.GetString($cert.PrivateKey.Decrypt($secret, $false)) -eq 'dsc-agent')
    } catch { return $false }
}

function Find-Certificate($store, [string]$thumbprint) {
    return @($store.Certificates | Where-Object { $_.Thumbprint -eq $thumbprint })
}

# New-Csp names the key container of a certificate.
function New-Csp([string]$thumbprint, $flags) {
    $csp = New-Object Security.Cryptography.CspParameters(24, 'Microsoft Enhanced RSA and AES Cryptographic Provider', ($prefix + $thumbprint))
    $csp.KeyNumber = 1 # AT_KEYEXCHANGE: the only kind of key that decrypts
    $csp.Flags = $flags
    return $csp
}

function Remove-Key([string]$thumbprint) {
    try {
        $rsa = New-Object Security.Cryptography.RSACryptoServiceProvider((New-Csp $thumbprint 'UseMachineKeyStore, UseExistingKey'))
        $rsa.PersistKeyInCsp = $false
        $rsa.Clear()
    } catch {
        return # there is no such container
    }
}

function Import-Certificate($store) {
    $j = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($ImportFile))
    $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2(, [Convert]::FromBase64String($j.Certificate))
    foreach ($c in (Find-Certificate $store $cert.Thumbprint)) {
        if (Test-Key $c) { return }
        $store.Remove($c)
    }
    $p = New-Object Security.Cryptography.RSAParameters
    foreach ($n in 'Modulus', 'Exponent', 'D', 'P', 'Q', 'DP', 'DQ', 'InverseQ') { $p.$n = [Convert]::FromBase64String($j.$n) }
    Remove-Key $cert.Thumbprint
    $rsa = New-Object Security.Cryptography.RSACryptoServiceProvider((New-Csp $cert.Thumbprint 'UseMachineKeyStore, UseNonExportableKey'))
    $rsa.PersistKeyInCsp = $true
    $rsa.ImportParameters($p)
    $cert.PrivateKey = $rsa
    $cert.FriendlyName = 'DSC Agent'
    $store.Add($cert)
    $stored = @(Find-Certificate $store $cert.Thumbprint)
    if ($stored.Count -ne 1 -or -not (Test-Key $stored[0])) {
        foreach ($c in $stored) { $store.Remove($c) }
        Remove-Key $cert.Thumbprint
        throw 'the certificate was imported but its key does not decrypt'
    }
}

$failure = ''
$store = $null
try {
    if ([bool]$ImportFile -eq [bool]$Remove) { throw 'give -ImportFile or -Remove' }
    $store = New-Object Security.Cryptography.X509Certificates.X509Store('My', 'LocalMachine')
    $store.Open('ReadWrite')
    if ($ImportFile) {
        Import-Certificate $store
    } else {
        foreach ($c in (Find-Certificate $store $Remove)) { $store.Remove($c) }
        Remove-Key $Remove
    }
} catch {
    $failure = [string]$_.Exception.Message
} finally {
    if ($store) { $store.Close() }
}
if ($failure) {
    [Console]::Error.WriteLine("agent-certificate: $failure")
    exit 1
}
Write-Output '{"Status":"OK"}'
exit 0
