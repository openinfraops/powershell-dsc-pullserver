package dscpm

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"time"
)

// signer builds the DSC Authorization signature per the spec's Shared
// credential. It mirrors the server's ValidateDSCRegistrationKey exactly:
//
//	stringToSign = base64(sha256(body)) + "\n" + x-ms-date
//	signature    = base64(hmacSHA256(stringToSign, registrationKey))
//
// and is sent as: Authorization: Shared <signature>.
type signer struct {
	key []byte
	now func() time.Time
}

// newSigner returns a signer for registrationKey. The key is the plain
// registration key; it is held in memory for as short as possible by callers.
func newSigner(registrationKey []byte) *signer {
	return &signer{key: registrationKey, now: time.Now}
}

// xMSDate formats the x-ms-date request header. The spec uses the RFC1123
// format with a four-digit year; we use UTC to be deterministic and portable.
func (s *signer) xMSDate() string {
	return s.now().UTC().Format(time.RFC1123)
}

// authorize computes the Authorization header value for a request body and
// x-ms-date header value.
func (s *signer) authorize(body []byte, xmsDate string) string {
	bodyHash := sha256.Sum256(body)
	bodyHashB64 := base64.StdEncoding.EncodeToString(bodyHash[:])
	stringToSign := bodyHashB64 + "\n" + xmsDate
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte(stringToSign))
	return "Shared " + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// Sign adds the Authorization and x-ms-date headers to a request for the given
// body. The body MUST be the exact bytes that will be sent, and the returned
// x-ms-date MUST be reused by the caller if it re-sends (the signature is
// bound to the date).
func (s *signer) Sign(reqHeaders func(string) string, body []byte) (authorization, xmsDate string) {
	xmsDate = s.xMSDate()
	return s.authorize(body, xmsDate), xmsDate
}

// verify validates an Authorization header against a body and x-ms-date, the
// mirror of the server-side check. It is used by tests against a throwaway
// stub server and by a future self-test. It never logs the key.
func (s *signer) verify(body []byte, xmsDate, authHeader string) bool {
	expected := s.authorize(body, xmsDate)
	received := authHeader
	if len(received) > len("Shared ") {
		received = received[len("Shared "):]
	}
	return hmac.Equal([]byte(received), []byte(expected[len("Shared "):]))
}
