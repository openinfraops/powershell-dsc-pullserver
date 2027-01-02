package api

import (
	"archive/zip"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/utils"
	"io"
	"io/ioutil"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// uploadError carries an HTTP status for a rejected SAML key/cert upload.
type uploadError struct {
	status int
	msg    string
}

func (e *uploadError) Error() string { return e.msg }

var allowedSPFiles = map[string]bool{
	"sp.key":     true,
	"sp.crt.pem": true,
}

// SAMLUploadSPKeyCertHandler handles upload, validation, and archival of the SP
// key/cert. It is decomposed into read, parse, verify and persist steps so the
// security-sensitive key/cert validation is testable in isolation (F23).
func SAMLUploadSPKeyCertHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	keyBytes, certBytes, err := readSPKeyCertUpload(w, r)
	if err != nil {
		writeSPUploadError(w, err)
		return
	}
	privKey, cert, err := parseKeyPair(keyBytes, certBytes)
	if err != nil {
		writeSPUploadError(w, err)
		return
	}
	// Check key matches cert
	if !keysMatch(privKey, cert.PublicKey) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(w, `{"error":"Key does not match certificate"}`)
		return
	}
	if err := persistSPKeyCert(keyBytes, certBytes); err != nil {
		writeSPUploadError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// readSPKeyCertUpload parses the multipart form and returns the raw key and cert
// bytes. The total body size is bounded (the threshold passed to
// ParseMultipartForm only sets the memory limit, not the maximum size).
func readSPKeyCertUpload(w http.ResponseWriter, r *http.Request) ([]byte, []byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadRequestBody)
	err := r.ParseMultipartForm(10 << 20) // 10MB max
	if err != nil {
		return nil, nil, &uploadError{http.StatusBadRequest, "Invalid form data"}
	}
	keyFile, _, err := r.FormFile("sp_key")
	if err != nil {
		return nil, nil, &uploadError{http.StatusBadRequest, "Missing private key file"}
	}
	defer keyFile.Close()
	certFile, _, err := r.FormFile("sp_cert")
	if err != nil {
		return nil, nil, &uploadError{http.StatusBadRequest, "Missing certificate file"}
	}
	defer certFile.Close()
	keyBytes, err := ioutil.ReadAll(keyFile)
	if err != nil {
		return nil, nil, &uploadError{http.StatusInternalServerError, "Failed to read key file"}
	}
	certBytes, err := ioutil.ReadAll(certFile)
	if err != nil {
		return nil, nil, &uploadError{http.StatusInternalServerError, "Failed to read cert file"}
	}
	return keyBytes, certBytes, nil
}

// parseKeyPair decodes and parses the uploaded private key and certificate,
// checking the expected PEM block types.
func parseKeyPair(keyBytes, certBytes []byte) (interface{}, *x509.Certificate, error) {
	block, _ := pem.Decode(keyBytes)
	if block == nil || (block.Type != "PRIVATE KEY" && block.Type != "RSA PRIVATE KEY") {
		return nil, nil, &uploadError{http.StatusBadRequest, "Invalid private key format"}
	}
	privKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		privKey, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, nil, &uploadError{http.StatusBadRequest, "Invalid private key"}
		}
	}
	certBlock, _ := pem.Decode(certBytes)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, nil, &uploadError{http.StatusBadRequest, "Invalid certificate format"}
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, &uploadError{http.StatusBadRequest, "Invalid certificate"}
	}
	return privKey, cert, nil
}

// persistSPKeyCert archives the existing key/cert (best effort) and writes the new
// ones next to the executable.
func persistSPKeyCert(keyBytes, certBytes []byte) error {
	exeDir, err := utils.ExePath()
	if err != nil {
		return &uploadError{http.StatusInternalServerError, "Failed to resolve executable path"}
	}
	baseDir := filepath.Dir(exeDir)

	archiveDir := filepath.Join(baseDir, "saml_keycert_archive")
	_ = os.MkdirAll(archiveDir, 0700)
	if fileExistsSP("sp.key") && fileExistsSP("sp.crt.pem") {
		zipName := filepath.Join(archiveDir, time.Now().Format("20060102_150405")+"_sp_keycert.zip")
		zipFile, err := os.Create(zipName)
		if err == nil {
			zipWriter := zip.NewWriter(zipFile)
			// Best-effort archive of the existing key/cert: a failed addFileToZip
			// only yields an incomplete backup, never a failed upload.
			_ = addFileToZip(zipWriter, "sp.key")
			_ = addFileToZip(zipWriter, "sp.crt.pem")
			zipWriter.Close()
			zipFile.Close()
		}
	}
	absKeyPath, err := resolveSPFilePath("sp.key")
	if err != nil {
		return &uploadError{http.StatusInternalServerError, "Invalid key path"}
	}
	absCertPath, err := resolveSPFilePath("sp.crt.pem")
	if err != nil {
		return &uploadError{http.StatusInternalServerError, "Invalid cert path"}
	}
	if err := ioutil.WriteFile(absKeyPath, keyBytes, 0600); err != nil {
		return &uploadError{http.StatusInternalServerError, "Failed to write key file"}
	}
	if err := ioutil.WriteFile(absCertPath, certBytes, 0644); err != nil {
		return &uploadError{http.StatusInternalServerError, "Failed to write cert file"}
	}
	return nil
}

// writeSPUploadError writes the JSON error body for a failed SP key/cert upload.
func writeSPUploadError(w http.ResponseWriter, err error) {
	var ue *uploadError
	if errors.As(err, &ue) {
		w.WriteHeader(ue.status)
		fmt.Fprintf(w, `{"error":"%s"}`, ue.msg)
		return
	}
	w.WriteHeader(http.StatusInternalServerError)
	fmt.Fprintf(w, `{"error":"Upload failed"}`)
}

func resolveSPFilePath(filename string) (string, error) {
	if !allowedSPFiles[filename] {
		return "", fmt.Errorf("unsupported SP file")
	}
	exePath, err := utils.ExePath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(exePath), filename), nil
}

func fileExistsSP(filename string) bool {
	absPath, err := resolveSPFilePath(filename)
	if err != nil {
		return false
	}
	_, err = os.Stat(absPath)
	return err == nil
}

func addFileToZip(zipWriter *zip.Writer, filename string) error {
	absPath, err := resolveSPFilePath(filename)
	if err != nil {
		return err
	}
	file, err := os.Open(absPath)
	if err != nil {
		return err
	}
	defer file.Close()
	w, err := zipWriter.Create(filepath.Base(filename))
	if err != nil {
		return err
	}
	_, err = io.Copy(w, file)
	return err
}

// keysMatch checks if private key matches public key
func keysMatch(priv interface{}, pub interface{}) bool {
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		return k.PublicKey.Equal(pub)
	case *ecdsa.PrivateKey:
		return k.PublicKey.Equal(pub)
	case ed25519.PrivateKey:
		return k.Public().(ed25519.PublicKey).Equal(pub)
	default:
		return false
	}
}
