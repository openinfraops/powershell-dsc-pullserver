package routes

import (
	"database/sql"
	"net/http"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/dsc"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/utils"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// RegisterDSCRoutes sets up all DSC (.svc) endpoints on the provided mux.
//
// The per-domain stores (OPT6/F24) are built here and injected into the
// handlers, so a handler holds no sql.DB handle and never reaches for the
// process-wide db.Shared() pool.
func RegisterDSCRoutes(mux *http.ServeMux, dbConn *sql.DB) {
	driver := ""
	if config.Current != nil {
		driver = config.Current.Database.Driver
	}
	nodeStore := store.NewNodeStore(dbConn, driver)

	// Strict MS-DSCPM registration route: PUT only.
	mux.HandleFunc("PUT /PSDSCPullServer.svc/{node}", dsc.RegisterHandler(dbConn))
	mux.HandleFunc("GET /PSDSCPullServer.svc/{node}/{config}/ConfigurationContent", func(w http.ResponseWriter, r *http.Request) {
		dsc.ConfigurationContentHandler(nodeStore, w, r)
	})
	mux.HandleFunc("POST /PSDSCPullServer.svc/{node}/SendReport", dsc.SendReportHandler(dbConn))
	mux.HandleFunc("POST /PSDSCPullServer.svc/{node}/CertificateRotation", func(w http.ResponseWriter, r *http.Request) {
		dsc.CertificateRotationHandler(nodeStore, w, r)
	})
	mux.HandleFunc("GET /PSDSCPullServer.svc/{node}/{reports}", func(w http.ResponseWriter, r *http.Request) {
		dsc.GetReportsHandler(nodeStore, w, r)
	})
	mux.HandleFunc("POST /PSDSCPullServer.svc/{id}/GetDscAction", func(w http.ResponseWriter, r *http.Request) {
		raw := r.PathValue("id")
		agentId := utils.ExtractAgentId(raw)
		// OPT4/F19 — per-poll line; debug level (off unless log_level=debug).
		logs.Debugf("[GETDSCACTION-ROUTE] rawId=%q extractedAgentId=%q", raw, agentId)
		dsc.GetDscActionNodeHandlerWithId(nodeStore, w, r, agentId)
	})
	mux.HandleFunc("GET /PSDSCPullServer.svc/{module}/ModuleContent", func(w http.ResponseWriter, r *http.Request) {
		moduleSeg := r.PathValue("module")
		var name, version string
		if len(moduleSeg) > 9 && moduleSeg[:8] == "Modules(" && moduleSeg[len(moduleSeg)-1:] == ")" {
			inner := moduleSeg[8 : len(moduleSeg)-1]
			parts := strings.Split(inner, ",")
			for _, part := range parts {
				kv := strings.SplitN(part, "=", 2)
				if len(kv) == 2 {
					k := strings.TrimSpace(kv[0])
					v := strings.Trim(kv[1], "'\"")
					if k == "ModuleName" {
						name = v
					} else if k == "ModuleVersion" {
						version = v
					}
				}
			}
		}
		// OPT4/F19 — per-poll line; debug level (off unless log_level=debug).
		logs.Debugf("[MODULECONTENT] Agent request ModuleName=%s, ModuleVersion=%s", name, version)
		checksum := r.URL.Query().Get("Checksum")
		q := r.URL.Query()
		q.Set("ModuleName", name)
		q.Set("ModuleVersion", version)
		if checksum != "" {
			q.Set("Checksum", checksum)
		}
		r.URL.RawQuery = q.Encode()
		dsc.ModuleDownloadHandler(dbConn)(w, r)
	})
}
