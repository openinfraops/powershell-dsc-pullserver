package api

import (
	"log/slog"
	"net/http"
)

// internalError logs the underlying error with request context and writes a
// generic 500 response. Database, driver and filesystem detail must never reach
// the client (T8 hardening); label is a short, stable description of the
// operation and appears in the server log.
func internalError(w http.ResponseWriter, r *http.Request, label string, err error) {
	slog.Error(label, "method", r.Method, "path", r.URL.Path, "error", err)
	http.Error(w, "Internal error", http.StatusInternalServerError)
}

// badRequestError logs the underlying error and writes a short fixed 400
// response. It is used when an operation fails on the database/library side and
// the detail must not be exposed verbatim to the client (T8 hardening).
func badRequestError(w http.ResponseWriter, r *http.Request, label string, err error) {
	slog.Error(label, "method", r.Method, "path", r.URL.Path, "error", err)
	http.Error(w, "Bad request", http.StatusBadRequest)
}

// conflictError logs the underlying error and writes a 409 with the error's
// message. It is used for a state-precondition failure (e.g. approving a ring
// that is no longer waiting for manual approval, or recalling a version that has
// already reached a node), where the message is an operational explanation the
// caller must see, not a database/driver detail.
func conflictError(w http.ResponseWriter, r *http.Request, label string, err error) {
	slog.Error(label, "method", r.Method, "path", r.URL.Path, "error", err)
	http.Error(w, err.Error(), http.StatusConflict)
}
