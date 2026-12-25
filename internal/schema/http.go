package schema

import "net/http"

// statusRecorder wraps http.ResponseWriter to capture status code
// Centralized for middleware use

type StatusRecorder struct {
	http.ResponseWriter
	Status int
}

func (r *StatusRecorder) WriteHeader(code int) {
	r.Status = code
	r.ResponseWriter.WriteHeader(code)
}
