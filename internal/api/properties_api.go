package api

import (
	"database/sql"
	"encoding/json"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"net/http"
	"strconv"
)

// --- Properties CRUD ---
func PropertiesListHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rows, _ := dbConn.Query("SELECT id, name, description, priority FROM properties ORDER BY priority, name")
		var props []schema.Property
		for rows.Next() {
			var p schema.Property
			_ = rows.Scan(&p.ID, &p.Name, &p.Description, &p.Priority)
			props = append(props, p)
		}
		w.Header().Set("Content-Type", "application/json")
		if props == nil {
			props = make([]schema.Property, 0)
		}
		_ = json.NewEncoder(w).Encode(props)
	}
}

func PropertiesCreateHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var p schema.Property
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, "Bad request", http.StatusBadRequest)
			return
		}
		if !auth.IsAdmin(r, dbConn) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		id, err := store.InsertReturningID(dbConn, "INSERT INTO properties (name, description, priority) VALUES (?, ?, ?)", p.Name, p.Description, p.Priority)
		if err != nil {
			badRequestError(w, r, "properties: create", err)
			return
		}
		p.ID = int(id)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(p)
	}
}

func PropertiesGetHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.Atoi(r.PathValue("id"))
		row := dbConn.QueryRow("SELECT id, name, description, priority FROM properties WHERE id = ?", id)
		var p schema.Property
		if err := row.Scan(&p.ID, &p.Name, &p.Description, &p.Priority); err != nil {
			http.Error(w, "Not found", 404)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(p)
	}
}

func PropertiesUpdateHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.Atoi(r.PathValue("id"))
		var p schema.Property
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, "Bad request", http.StatusBadRequest)
			return
		}
		if !auth.IsAdmin(r, dbConn) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		_, err := dbConn.Exec("UPDATE properties SET name=?, description=?, priority=? WHERE id=?", p.Name, p.Description, p.Priority, id)
		if err != nil {
			badRequestError(w, r, "properties: update", err)
			return
		}
		w.WriteHeader(204)
	}
}

func PropertiesDeleteHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.Atoi(r.PathValue("id"))
		if !auth.IsAdmin(r, dbConn) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		_, err := dbConn.Exec("DELETE FROM properties WHERE id=?", id)
		if err != nil {
			badRequestError(w, r, "properties: delete", err)
			return
		}
		w.WriteHeader(204)
	}
}

// --- Node Properties CRUD ---
func NodePropertiesListHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		node := r.PathValue("nodename")
		rows, _ := dbConn.Query("SELECT node_id, property_id, value FROM node_properties WHERE node_id = ?", node)
		var props []schema.NodeProperty
		for rows.Next() {
			var p schema.NodeProperty
			_ = rows.Scan(&p.NodeName, &p.PropertyID, &p.Value)
			props = append(props, p)
		}
		w.Header().Set("Content-Type", "application/json")
		if props == nil {
			props = make([]schema.NodeProperty, 0)
		}
		_ = json.NewEncoder(w).Encode(props)
	}
}

func NodePropertiesCreateHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		node := r.PathValue("nodename")
		var p schema.NodeProperty
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, "Bad request", http.StatusBadRequest)
			return
		}
		p.NodeName = node
		_, err := dbConn.Exec("INSERT INTO node_properties (node_id, property_id, value) VALUES (?, ?, ?)", p.NodeName, p.PropertyID, p.Value)
		if err != nil {
			badRequestError(w, r, "properties: node create", err)
			return
		}
		w.WriteHeader(201)
	}
}

func NodePropertyGetHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		node := r.PathValue("nodename")
		pid, _ := strconv.Atoi(r.PathValue("property_id"))
		row := dbConn.QueryRow("SELECT node_id, property_id, value FROM node_properties WHERE node_id = ? AND property_id = ?", node, pid)
		var p schema.NodeProperty
		if err := row.Scan(&p.NodeName, &p.PropertyID, &p.Value); err != nil {
			http.Error(w, "Not found", 404)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(p)
	}
}

func NodePropertyUpdateHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		node := r.PathValue("nodename")
		pid, _ := strconv.Atoi(r.PathValue("property_id"))
		var p schema.NodeProperty
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, "Bad request", http.StatusBadRequest)
			return
		}
		_, err := dbConn.Exec("UPDATE node_properties SET value=? WHERE node_id=? AND property_id=?", p.Value, node, pid)
		if err != nil {
			badRequestError(w, r, "properties: node update", err)
			return
		}
		w.WriteHeader(204)
	}
}

func NodePropertyDeleteHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		node := r.PathValue("nodename")
		pid, _ := strconv.Atoi(r.PathValue("property_id"))
		_, err := dbConn.Exec("DELETE FROM node_properties WHERE node_id=? AND property_id=?", node, pid)
		if err != nil {
			badRequestError(w, r, "properties: node delete", err)
			return
		}
		w.WriteHeader(204)
	}
}
