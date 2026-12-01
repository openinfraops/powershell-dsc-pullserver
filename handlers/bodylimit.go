package handlers

import (
	"errors"
	"io"
	"net/http"
)

// bounds for HTTP request body sizes, in bytes.
const (
	// maxDSCRequestBody bounds the bodies of the DSC endpoints (registration,
	// SendReport reports, GetDscAction). The DSC spec returns metadata and
	// reports of a few KB to a few MB; 20 MiB is very generous while still
	// preventing memory exhaustion from a huge body.
	maxDSCRequestBody = 20 << 20 // 20 MiB

	// maxUploadRequestBody bounds the multipart upload bodies (nupkg/zip, MOF,
	// SAML certificate). 64 MiB covers large modules while bounding memory.
	maxUploadRequestBody = 64 << 20 // 64 MiB
)

// readBodyLimited reads the request body while bounding it to limit bytes.
// If limit <= 0, a default value is used. On overflow, the appropriate HTTP
// response is written (413) and an error is returned; on any other read error,
// a 400 is written.
func readBodyLimited(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	if limit <= 0 {
		limit = maxDSCRequestBody
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "Unable to read request body", http.StatusBadRequest)
		}
		return nil, err
	}
	return body, nil
}
