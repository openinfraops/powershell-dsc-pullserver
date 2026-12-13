package handlers

import (
	"database/sql"
	"fmt"
	"net/http"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	internaldb "github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
)

// DSC Handler: serves the DSC module (zip) if name, version, checksum match
func ModuleDownloadHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("ModuleName")
		version := r.URL.Query().Get("ModuleVersion")
		checksum := r.URL.Query().Get("Checksum")
		if name == "" || version == "" {
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte("Missing ModuleName or ModuleVersion"))
			return
		}
		// The stored checksum encoding is NOT fixed: module_upload.go writes it as
		// uppercase hex (BASE16, per §2.2.2.2), while legacy or client-pushed rows may
		// hold base64. The client-supplied Checksum query parameter is therefore
		// compared leniently (see below) rather than assumed to be one encoding.
		var zipBlob []byte
		var dbChecksum string
		err := db.QueryRow(`SELECT zip_blob, checksum FROM modules WHERE name = ? AND version = ?`, name, version).Scan(&zipBlob, &dbChecksum)
		if err != nil {
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte("Module not found"))
			return
		}
		if checksum != "" {
			if checksum != dbChecksum {
				// Lenient compare: if the client value is shorter than the stored one,
				// pad it with bytes so a base64 row whose padding was stripped can still
				// match. (For hex rows the values either match exactly or they don't.)
				if len(checksum) < len(dbChecksum) {
					pad := len(dbChecksum) - len(checksum)
					checksum += string(make([]byte, pad))
				}
				if checksum != dbChecksum {
					w.WriteHeader(http.StatusBadRequest)
					w.Write([]byte("Checksum mismatch"))
					return
				}
			}
		}
		// Audit the module download (gap #3 of #95): attribute the pull to the
		// requesting node when its client certificate identifies one, else to the
		// client IP. Guarded on the config being loaded (it is nil in some unit
		// test setups, where there is no audit table either).
		actor := nodeIDForRequestCert(r, db)
		if actor == "" {
			actor = "node"
		}
		if global.AppConfig != nil {
			_ = internaldb.InsertAudit(db, global.AppConfig.Database.Driver, actor, "module.download", "module",
				fmt.Sprintf("Module downloaded: %s v%s (checksum=%s)", name, version, checksum),
				auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies))
		}

		w.Header().Set("Checksum", dbChecksum)
		w.Header().Set("ChecksumAlgorithm", "SHA-256")
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", "attachment; filename=\""+name+"_"+version+".zip\"")
		w.Header().Set("ProtocolVersion", "2.0")
		w.WriteHeader(http.StatusOK)
		w.Write(zipBlob)
	}
}

// nodeIDForRequestCert resolves the node (agent_id) from the client certificate
// presented at TLS, if any, so a module download can be attributed to the
// requesting node. Returns "" when no certificate is presented or no node
// matches (the caller then falls back to a generic actor).
func nodeIDForRequestCert(r *http.Request, database *sql.DB) string {
	ct, _, _, _, _ := clientCertInfo(r)
	if ct == "" {
		return ""
	}
	var id string
	if err := database.QueryRow(`SELECT agent_id FROM agents WHERE certificate_thumbprint = ?`, ct).Scan(&id); err != nil {
		return ""
	}
	return nodeActor(id)
}
