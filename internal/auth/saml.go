package auth

import (
	"context"
	"crypto/tls"
	"fmt"
	"path/filepath"
	"github.com/openinfraops/powershell-dsc-pullserver/utils"
	"net/http"
	"net/url"
	"crypto"
	samlsp "github.com/crewjam/saml/samlsp"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
)

// InitSamlMiddleware initializes the SAML middleware if enabled, otherwise returns nil
func InitSamlMiddleware(appCfg *schema.AppConfig) (*samlsp.Middleware, error) {
	if appCfg == nil || !appCfg.SAML.Enabled {
		return nil, nil
	}
	   // Dynamically resolve the key/cert file paths if necessary
	   spKeyPath := appCfg.SAML.SPKeyFile
	   spCertPath := appCfg.SAML.SPCertFile
	   if !filepath.IsAbs(spKeyPath) || !filepath.IsAbs(spCertPath) {
		   exePath, err := utils.ExePath()
		   if err != nil {
			   return nil, fmt.Errorf("Error locating executable: %v", err)
		   }
		   baseDir := filepath.Dir(exePath)
		   if !filepath.IsAbs(spKeyPath) {
			   spKeyPath = filepath.Join(baseDir, spKeyPath)
		   }
		   if !filepath.IsAbs(spCertPath) {
			   spCertPath = filepath.Join(baseDir, spCertPath)
		   }
	   }
	   // Load the private key and the certificate
	   cert, err := tls.LoadX509KeyPair(spCertPath, spKeyPath)
	   if err != nil {
		   return nil, fmt.Errorf("Error loading SP key/cert: %v", err)
	   }
	// Use the config's entity_id for the SP URL
	spURL := appCfg.SAML.EntityID
	idpMetadataURL := appCfg.SAML.IdpMetadataURL
	parsedIdpURL, err := url.Parse(idpMetadataURL)
	if err != nil {
		return nil, fmt.Errorf("Error parsing IdP Metadata URL: %v", err)
	}
	idpMetadata, err := samlsp.FetchMetadata(context.Background(), http.DefaultClient, *parsedIdpURL)
	if err != nil {
		return nil, fmt.Errorf("Error fetching IdP metadata: %v", err)
	}
	parsedSpURL, err := url.Parse(spURL)
	if err != nil {
		return nil, fmt.Errorf("Error parsing SP URL: %v", err)
	}
	samlOptions := samlsp.Options{
		URL:            *parsedSpURL,
		Key:            cert.PrivateKey.(crypto.Signer),
		Certificate:    cert.Leaf,
		IDPMetadata:    idpMetadata,
		CookieName:     "saml_session",
		CookieSameSite: http.SameSiteNoneMode,
	}
	samlMiddleware, err := samlsp.New(samlOptions)
	if err != nil {
		return nil, fmt.Errorf("Error initializing SAML middleware: %v", err)
	}
	if samlMiddleware != nil {
		// Force the EntityID to the value from the config
		samlMiddleware.ServiceProvider.EntityID = appCfg.SAML.EntityID
	}
	return samlMiddleware, nil
}


