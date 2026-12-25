package config

// Current is the application configuration loaded at start-up. It replaces the
// former internal/config.Current (OPT5/F27): it is a mutable package-level
// variable so the scheduler / API hot-reload path can update it live, and so
// callers can read and assign it directly. Access is not synchronised (the same
// is true of the global it replaced); it is written once at start-up and on an
// administrator-triggered hot reload.
var Current *AppConfig

// SecretCertFile returns the path of the public encryption certificate used to
// encrypt secrets (empty if the config is not loaded).
func SecretCertFile() string {
	if Current == nil {
		return ""
	}
	return Current.DSCPullServer.SecretCertificateFile
}

// SecretCertThumbprint returns the thumbprint of the secret encryption
// certificate (empty if the config is not loaded).
func SecretCertThumbprint() string {
	if Current == nil {
		return ""
	}
	return Current.DSCPullServer.SecretCertificateThumbprint
}
