package api

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// genSPKeyCert generates a self-signed SP certificate and its matching RSA
// private key, both PEM-encoded.
func genSPKeyCert(t *testing.T) (keyPEM, certPEM []byte) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "sp.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	return keyPEM, certPEM
}

func spUploadRequest(t *testing.T, method, token string, keyPEM, certPEM []byte) *http.Request {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("sp_key", "sp.key")
	if err != nil {
		t.Fatalf("create key field: %v", err)
	}
	_, _ = fw.Write(keyPEM)
	fw2, err := mw.CreateFormFile("sp_cert", "sp.crt.pem")
	if err != nil {
		t.Fatalf("create cert field: %v", err)
	}
	_, _ = fw2.Write(certPEM)
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart: %v", err)
	}
	req := httptest.NewRequest(method, "/api/v1/saml/upload_sp_keycert", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if token != "" {
		req.Header.Set("Authorization", "Token "+token)
	}
	return req
}

// TestSAMLUploadSPKeyCertNonAdminForbidden: uploading SP key/cert is admin-only,
// enforced by the route-level admin gate.
func TestSAMLUploadSPKeyCertNonAdminForbidden(t *testing.T) {
	db := setupMigratedAPI(t)
	_, userTok := seedUser(t, db, "user@x.local", "user")
	keyPEM, certPEM := genSPKeyCert(t)

	handler := adminOnlyForTest(db)(http.HandlerFunc(SAMLUploadSPKeyCertHandler))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, spUploadRequest(t, http.MethodPost, userTok, keyPEM, certPEM))
	if w.Code != http.StatusForbidden {
		t.Fatalf("non-admin upload: status %d, want 403", w.Code)
	}
}

// TestSAMLUploadSPKeyCertMethodRejected: a non-POST request is refused with 405.
func TestSAMLUploadSPKeyCertMethodRejected(t *testing.T) {
	db := setupMigratedAPI(t)
	_, adminTok := seedUser(t, db, "admin@x.local", "admin")
	keyPEM, certPEM := genSPKeyCert(t)

	handler := adminOnlyForTest(db)(http.HandlerFunc(SAMLUploadSPKeyCertHandler))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, spUploadRequest(t, http.MethodGet, adminTok, keyPEM, certPEM))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET upload: status %d, want 405", w.Code)
	}
}

// TestSAMLUploadSPKeyCertMismatch: a key and certificate that do not match are
// refused, and the private key does not leak into the response.
func TestSAMLUploadSPKeyCertMismatch(t *testing.T) {
	db := setupMigratedAPI(t)
	_, adminTok := seedUser(t, db, "admin@x.local", "admin")
	keyA, _ := genSPKeyCert(t)
	_, certB := genSPKeyCert(t) // different pair

	handler := adminOnlyForTest(db)(http.HandlerFunc(SAMLUploadSPKeyCertHandler))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, spUploadRequest(t, http.MethodPost, adminTok, keyA, certB))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("mismatch upload: status %d, want 400 (body=%s)", w.Code, w.Body.String())
	}
	if bytes.Contains(w.Body.Bytes(), keyA) {
		t.Fatal("private key must not leak into the response body")
	}
}

// TestSAMLUploadSPKeyCertNonPEM: a non-PEM key and certificate are refused.
func TestSAMLUploadSPKeyCertNonPEM(t *testing.T) {
	db := setupMigratedAPI(t)
	_, adminTok := seedUser(t, db, "admin@x.local", "admin")

	handler := adminOnlyForTest(db)(http.HandlerFunc(SAMLUploadSPKeyCertHandler))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, spUploadRequest(t, http.MethodPost, adminTok, []byte("not a pem key"), []byte("not a pem cert")))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("non-PEM upload: status %d, want 400 (body=%s)", w.Code, w.Body.String())
	}
}

// TestSAMLUploadSPKeyCertValid: a matching key/cert pair is accepted (204).
func TestSAMLUploadSPKeyCertValid(t *testing.T) {
	db := setupMigratedAPI(t)
	_, adminTok := seedUser(t, db, "admin@x.local", "admin")
	keyPEM, certPEM := genSPKeyCert(t)

	handler := adminOnlyForTest(db)(http.HandlerFunc(SAMLUploadSPKeyCertHandler))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, spUploadRequest(t, http.MethodPost, adminTok, keyPEM, certPEM))
	if w.Code != http.StatusNoContent {
		t.Fatalf("valid upload: status %d, want 204 (body=%s)", w.Code, w.Body.String())
	}
	if bytes.Contains(w.Body.Bytes(), keyPEM) {
		t.Fatal("private key must not leak into the response body")
	}
}
