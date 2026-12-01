package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// secretEncryptionCN is the Common Name of the self-signed certificate dedicated
// to encrypting configuration secrets (CMS / Protect-CmsMessage).
const secretEncryptionCN = "dsc-secret-encryption" // #nosec G101 -- Common Name of the certificate, not an identifier

// runInitSecretKey handles the CLI subcommand "init-secret-key". It generates a
// self-signed X.509 (RSA) certificate used to encrypt configuration secrets via
// Protect-CmsMessage:
//
//   - the certificate is installed in the LocalMachine "My" store (the compiler
//     script uses it to decrypt [Encrypted] values via Unprotect-CmsMessage);
//   - the PUBLIC certificate is exported as .cer: it is used to encrypt secrets
//     (Convert-DSCPassword) and is passed to the compiler script via the
//     -PublicKeyPath argument.
//
// Generation delegates to New-SelfSignedCertificate (Windows PowerShell) because
// it must place the private key in the system certificate store, and set the
// Document Encryption EKU (1.3.6.1.4.1.311.80.1) expected by CMS.
//
// Regenerating the key invalidates the [Encrypted] values already present in the
// database/git: they will need to be re-encrypted.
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

	// Generates the certificate (private key in the store) and exports the public .cer.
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
	fmt.Println("Use Convert-DSCPassword with the public certificate to encrypt secrets:")
	fmt.Printf("  Convert-DSCPassword -Value 'Secret123' -PublicKeyPath '%s'\n", absPublicKey)
	fmt.Println("  -> paste the resulting [Encrypted]<...> value into the PSD1 (stored in git).")
	fmt.Println("=============================================================")
	return 0
}

// flagValue reads a simple flag (-name value or -name=value) from the arguments,
// ignoring the subcommand and the --config option (and its value). The
// subcommand can appear at any position, as allowed by hasSubcommand.
func flagValue(name, dflt string) string {
	args := os.Args[1:] // skip the executable name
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
