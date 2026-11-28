package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// secretEncryptionCN est le Common Name du certificat auto-signé dédié au
// chiffrement des secrets de configuration (CMS / Protect-CmsMessage).
const secretEncryptionCN = "dsc-secret-encryption" // #nosec G101 -- Common Name du certificat, pas une identifiant

// runInitSecretKey gère la sous-commande CLI "init-secret-key". Elle génère un
// certificat X.509 auto-signé (RSA) utilisé pour le chiffrement des secrets de
// la configuration via Protect-CmsMessage :
//
//   - le certificat est installé dans le magasin LocalMachine "My" (le script
//     compilateur s'en sert pour déchiffrer les [Encrypted] via
//     Unprotect-CmsMessage) ;
//   - le certificat PUBLIC est exporté en .cer : il sert à chiffrer les secrets
//     (Convert-PasswordForDSC) et est passé au script compilateur via
//     l'argument -PublicKeyPath.
//
// La génération délègue à New-SelfSignedCertificate (PowerShell Windows) car
// elle doit poser la clé privée dans le magasin de certificats système, et
// renseigner l'EKU Document Encryption (1.3.6.1.4.1.311.80.1) attendu par CMS.
//
// Régénérer la clé invalide les [Encrypted] déjà présents en base/git : ils
// devront être re-chiffrés.
func runInitSecretKey() int {
	publicKeyFile := flagValue("secret_cert_file", "dsc-secret-encryption.cer")
	certStoreLocation := flagValue("secret_cert_store", "Cert:\\LocalMachine\\My")
	years := flagValue("secret_cert_years", "5")

	if _, err := exec.LookPath("powershell"); err != nil {
		fmt.Println("Error: init-secret-key requires Windows PowerShell (New-SelfSignedCertificate).")
		return 1
	}
	if err := os.MkdirAll(filepath.Dir(publicKeyFile), 0755); err != nil {
		fmt.Printf("Error: failed to create directory for public key: %v\n", err)
		return 1
	}
	absPublicKey, err := filepath.Abs(publicKeyFile)
	if err != nil {
		absPublicKey = publicKeyFile
	}

	// Génère le certificat (clé privée dans le magasin) et exporte le .cer public.
	psCmd := fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
$cert = New-SelfSignedCertificate -CertStoreLocation '%s' -Subject 'CN=%s' -KeyUsage DataEncipherment,KeyEncipherment -Type Custom -TextExtension @("2.5.29.37={text}1.3.6.1.4.1.311.80.1") -NotAfter (Get-Date).AddYears(%s)
Export-Certificate -Cert $cert -FilePath '%s' -Type CERT | Out-Null
Write-Output $cert.Thumbprint
`, certStoreLocation, secretEncryptionCN, years, absPublicKey)

	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", psCmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		fmt.Printf("Error: failed to generate certificate: %v\n%s\n", err, string(out))
		return 1
	}
	thumbprint := strings.TrimSpace(string(out))
	if thumbprint == "" {
		fmt.Println("Error: certificate generation returned no thumbprint.")
		return 1
	}

	fmt.Println("=============================================================")
	fmt.Println("DSC secret-encryption key generated successfully.")
	fmt.Printf("  Public certificate : %s\n", absPublicKey)
	fmt.Printf("  Certificate CN      : %s\n", secretEncryptionCN)
	fmt.Printf("  Thumbprint (SHA1)   : %s\n", thumbprint)
	fmt.Printf("  Installed in        : %s\n", certStoreLocation)
	fmt.Println("")
	fmt.Println("Add to config.json under \"dsc_pullserver\":")
	fmt.Printf("  \"secret_certificate_file\": \"%s\",\n", absPublicKey)
	fmt.Printf("  \"secret_certificate_thumbprint\": \"%s\"\n", thumbprint)
	fmt.Println("")
	fmt.Println("Use Convert-PasswordForDSC with the public certificate to encrypt secrets:")
	fmt.Printf("  Convert-PasswordForDSC -Value 'Secret123' -PublicKeyPath '%s'\n", absPublicKey)
	fmt.Println("  -> paste the resulting [Encrypted]<...> value into the PSD1 (stored in git).")
	fmt.Println("=============================================================")
	return 0
}

// flagValue lit un flag simple (-name value ou -name=value) parmi les arguments,
// en ignorant la sous-commande et l'option --config (et sa valeur). La
// sous-commande peut apparaître à n'importe quelle position, comme le permet
// hasSubcommand.
func flagValue(name, dflt string) string {
	args := os.Args[1:] // saute le nom de l'exécutable
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.TrimLeft(a, "-") == "init-secret-key" {
			continue
		}
		if a == "--config" || a == "-config" {
			i++
			continue
		}
		if strings.HasPrefix(a, "--config=") || strings.HasPrefix(a, "-config=") {
			continue
		}
		if strings.HasPrefix(a, "-"+name+"=") {
			return strings.TrimPrefix(a, "-"+name+"=")
		}
		if a == "-"+name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return dflt
}
