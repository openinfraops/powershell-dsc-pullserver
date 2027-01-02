package logs

import (
	"fmt"
	"net/http"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
)

// loggingMiddleware logs all HTTP requests with method, path, remote addr, and status.
// The category argument routes the access line to the correct per-category log file:
// the DSC pull server (endpoints /PSDSCPullServer.svc/...) uses CategoryDSC, the
// Web UI / API uses CategoryUI. Without this, every access line carries the generic
// "[HTTP]" marker and would be classified as UI regardless of which server served it.
func LoggingMiddleware(next http.Handler, category Category) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &schema.StatusRecorder{ResponseWriter: w, Status: 200}
		next.ServeHTTP(rec, r)
		_ = WriteLogFileCategory(fmt.Sprintf("INFO [HTTP] %s %s %s %d", r.Method, r.URL.Path, r.RemoteAddr, rec.Status), category)
	})
}
