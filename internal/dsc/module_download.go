package dsc

import (
	"database/sql"
	"fmt"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"log/slog"
	"net/http"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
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
		// F4 — ModuleContent must honour the same quarantine and gate rules as
		// ConfigurationContent. When the caller presents a client certificate that
		// resolves to a registered node, refuse a trashed, quarantined or gated node.
		// Callers with no resolvable node (mTLS off, bypass mode) are left unchanged. A
		// database error on a serving path fails closed (F9/F20).
		agentID, trashed, err := agentForRequestCert(r, db)
		if err != nil {
			slog.Error(fmt.Sprintf("[MODULECONTENT] Error looking up the node of the client certificate: %v", err))
			http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
			return
		}
		if trashed {
			slog.Warn(fmt.Sprintf("[MODULECONTENT] Refusing module to trashed agentId=%q", agentID))
			_ = notifySoftDeletedAgentContact(db, agentID)
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		if agentID != "" {
			awaiting, err := store.AgentAwaitsApproval(db, agentID)
			if err != nil {
				slog.Error(fmt.Sprintf("[MODULECONTENT] Error reading the state of agentId=%q: %v", agentID, err))
				http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
				return
			}
			if awaiting {
				slog.Warn(fmt.Sprintf("[MODULECONTENT] Refusing module to agentId=%q: re-registration awaits approval", agentID))
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			quarantined, err := store.AgentQuarantineState(db, agentID)
			if err != nil {
				slog.Error(fmt.Sprintf("[MODULECONTENT] Error checking quarantine for agentId=%q: %v", agentID, err))
				http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
				return
			}
			if quarantined {
				slog.Warn(fmt.Sprintf("[MODULECONTENT] Refusing module to quarantined agentId=%q", agentID))
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			decision, err := store.PullGateDecisionRefreshed(db, agentID)
			if err != nil {
				slog.Error(fmt.Sprintf("[MODULECONTENT] Error evaluating gate for agentId=%q: %v", agentID, err))
				http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
				return
			}
			if decision.Blocked {
				slog.Warn(fmt.Sprintf("[MODULECONTENT] Refusing module to agentId=%q (gated: %s)", agentID, decision.Reason))
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}
		// The stored checksum encoding is NOT fixed: module_upload.go writes it as
		// uppercase hex (BASE16, per §2.2.2.2), while legacy or client-pushed rows may
		// hold base64. The client-supplied Checksum query parameter is therefore
		// compared leniently (see below) rather than assumed to be one encoding.
		var zipBlob []byte
		var dbChecksum string
		err = db.QueryRow(`SELECT zip_blob, checksum FROM modules WHERE name = ? AND version = ?`, name, version).Scan(&zipBlob, &dbChecksum)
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
		// Audit the module download (gap #3): attribute the pull to the
		// requesting node when its client certificate identifies one, else to the
		// client IP. Guarded on the config being loaded (it is nil in some unit
		// test setups, where there is no audit table either).
		actor := nodeIDForRequestCert(r, db)
		if actor == "" {
			actor = "node"
		}
		if config.Current != nil {
			_ = store.InsertAudit(db, config.Current.Database.Driver, actor, "module.download", "module",
				fmt.Sprintf("Module downloaded: %s v%s (checksum=%s)", name, version, checksum),
				auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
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
	return NodeActor(id)
}

// agentForRequestCert returns the agent_id of the node that presented the client
// certificate at TLS, or "" when no certificate is presented or no node carries its
// thumbprint. Unlike nodeIDForRequestCert it returns the id itself (not an audit
// label), so a serving path can apply quarantine/gate checks to the node (F4).
//
// trashed is true when only nodes in the trash carry the certificate; a live node
// wins, as after a server registered again with the same certificate. A database
// error is returned: it must not be mistaken for an unknown certificate.
func agentForRequestCert(r *http.Request, database *sql.DB) (id string, trashed bool, err error) {
	ct, _, _, _, _ := clientCertInfo(r)
	if ct == "" {
		return "", false, nil
	}
	found, err := store.QueryOptional(database.QueryRow(`SELECT agent_id FROM agents WHERE certificate_thumbprint = ? AND deleted_at IS NULL`, ct), &id)
	if err != nil || found {
		return id, false, err
	}
	trashed, err = store.QueryOptional(database.QueryRow(`SELECT agent_id FROM agents WHERE certificate_thumbprint = ?`, ct), &id)
	return id, trashed, err
}
