package global

import "go-dsc-pull/internal/schema"

// Global application config (set at startup)
var AppConfig *schema.AppConfig

// SecretCertFile retourne le chemin du certificat public de chiffrement des
// secrets (vide si la config n'est pas chargée).
func SecretCertFile() string {
	if AppConfig == nil {
		return ""
	}
	return AppConfig.DSCPullServer.SecretCertificateFile
}

// SecretCertThumbprint retourne l'empreinte du certificat de chiffrement des
// secrets (vide si la config n'est pas chargée).
func SecretCertThumbprint() string {
	if AppConfig == nil {
		return ""
	}
	return AppConfig.DSCPullServer.SecretCertificateThumbprint
}
