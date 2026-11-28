<#
.SYNOPSIS
    Chiffre un secret pour qu'il puisse être stocké en clair (jamais) dans un
    PSD1 de configuration, sous la forme [Encrypted]<...>.

.DESCRIPTION
    Convert-PasswordForDSC protège une valeur avec le certificat PUBLIC de
    chiffrement des secrets généré par la commande serveur "init-secret-key".
    Le résultat est un bloc CMS (Protect-CmsMessage) préfixé par "[Encrypted]",
    prêt à être collé comme VALEUR d'un paramètre dans un PSD1 stocké en git.

    Pendant la compilation, le script Compile-Configurations.ps1 détecte ces
    valeurs [Encrypted], les déchiffre (Unprotect-CmsMessage, certificat privé
    présent dans le magasin LocalMachine "My"), puis les convertit en
    SecureString pour que DSC les chiffre à son tour avec le certificat du nœud.

    Le certificat privé ne sert qu'au serveur. Seul le certificat public est
    partagé (fichier .cer). Régénérer la clé via "init-secret-key" invalide les
    [Encrypted] déjà produits : il faut alors les re-chiffrer.

.PARAMETER Value
    La valeur secrète en clair à protéger (texte). Elle ne doit jamais être
    commitée dans le dépôt git.

.PARAMETER PublicKeyPath
    Chemin du certificat public (.cer) exporté par "init-secret-key".

.EXAMPLE
    Convert-PasswordForDSC -Value 'P@ssw0rd!' -PublicKeyPath .\dsc-secret-encryption.cer
    # -> '[Encrypted]<MIAGCSqGSIb3DQEHA6CAMIACAQAxggFoMII...>'

.NOTES
    Nécessite PowerShell 5.1+ (cmdlet Protect-CmsMessage).
#>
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

# Chiffre via CMS. Le bloc produit est préfixé par "[Encrypted]" pour être
# détectable par le compilateur.
try {
    $protected = Protect-CmsMessage -To $cert -Content $Value
} catch {
    throw "Protect-CmsMessage failed (is '$PublicKeyPath' a valid certificate?): $($_.Exception.Message)"
}

return "[Encrypted]$protected"
