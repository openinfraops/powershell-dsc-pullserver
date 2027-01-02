package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// maxConfigurationContents is the number of MOFs that one answer can hold: any signed-in
// user can ask for them, and each one is read from the database.
const maxConfigurationContents = 50

// configurationSummary is a configuration without the field mof_file.
type configurationSummary struct {
	schema.ConfigurationModel
	MofFile *struct{} `json:"mof_file,omitempty"` // hides the field of ConfigurationModel
}

// ListConfigurationModelsHandler answers GET /api/v1/configuration_models.
//
// The MOFs are returned with content=1 only, maxConfigurationContents at most. They are
// then read and sent one at a time, to keep them out of the memory of the server.
func ListConfigurationModelsHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		// DataTable serverSide mode: the browser sends the draw parameter.
		if q.Get("draw") != "" {
			ListConfigurationModelsDataTableHandler(dbConn)(w, r)
			return
		}
		if q.Get("count") == "1" {
			var count int
			if err := dbConn.QueryRow("SELECT COUNT(*) FROM configuration_model").Scan(&count); err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]int{"count": count})
			return
		}
		filter, err := configurationListFilter(q)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		list, err := store.ListConfigurationVersions(dbConn, filter)
		if err != nil {
			internalError(w, r, "configuration_model: list", err)
			return
		}
		if q.Get("content") != "1" {
			out := make([]configurationSummary, len(list))
			for i := range list {
				out[i].ConfigurationModel = list[i]
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(out)
			return
		}
		streamConfigurations(w, dbConn, list)
	}
}

// configurationListFilter reads current, limit and offset. A value that is not valid is
// refused: ignoring it would send everything.
func configurationListFilter(q url.Values) (store.ConfigurationListFilter, error) {
	f := store.ConfigurationListFilter{CurrentOnly: q.Get("current") == "1"}
	var err error
	if raw := q.Get("limit"); raw != "" {
		if f.Limit, err = strconv.Atoi(raw); err != nil || f.Limit <= 0 {
			return f, errors.New("limit must be a number greater than 0")
		}
	}
	if q.Get("content") == "1" && (f.Limit == 0 || f.Limit > maxConfigurationContents) {
		return f, fmt.Errorf("content=1 needs a limit from 1 to %d: use offset to read the next versions", maxConfigurationContents)
	}
	if raw := q.Get("offset"); raw != "" {
		if f.Offset, err = strconv.Atoi(raw); err != nil || f.Offset < 0 {
			return f, errors.New("offset must be 0 or a greater number")
		}
	}
	return f, nil
}

// streamConfigurations sends the versions of list as a JSON array, with their MOF.
//
// Each MOF has its own query: a slow client must not keep a query open, which would hold
// a connection, and locks on SQL Server.
func streamConfigurations(w http.ResponseWriter, dbConn *sql.DB, list []schema.ConfigurationModel) {
	started := false
	fail := func(err error) {
		logs.Errorf("[CONFIG] Sending the list of configurations: %v", err)
		if started {
			// The code 200 is already sent: cut the answer, so that the client does not
			// take a part of the list for all of it.
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(http.StatusInternalServerError)
	}
	for _, cm := range list {
		err := store.ReadConfigurationContent(dbConn, &cm)
		if errors.Is(err, sql.ErrNoRows) {
			continue // deleted since the list was read
		}
		if err != nil {
			fail(err)
			return
		}
		row, err := json.Marshal(cm)
		if err != nil {
			fail(err)
			return
		}
		separator := ","
		if !started {
			separator = "["
			w.Header().Set("Content-Type", "application/json")
			started = true
		}
		if _, err := io.WriteString(w, separator); err != nil {
			return // the client is gone
		}
		if _, err := w.Write(row); err != nil {
			return
		}
	}
	if !started {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "[")
	}
	_, _ = io.WriteString(w, "]\n")
}
