package api

import (
	"context"
	"database/sql"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// Every action asked by a client is audited with the address of this client, also behind
// a trusted proxy (#145).

func TestAuditHasTheClientAddress(t *testing.T) {
	checkAuditAddress(t, testutil.SetupReregServerDB(t))
}

func TestMSSQL_AuditHasTheClientAddress(t *testing.T) {
	checkAuditAddress(t, testutil.SetupMSSQLReregServerDB(t))
}

func checkAuditAddress(t *testing.T, db *sql.DB) {
	t.Helper()
	testutil.MustExec(t, db, `INSERT INTO users (first_name, last_name, email, password_hash, role) VALUES ('A', 'B', 'admin@audit.local', 'x', 'admin')`)
	var userID int64
	if err := db.QueryRow(`SELECT id FROM users WHERE email = 'admin@audit.local'`).Scan(&userID); err != nil {
		t.Fatal(err)
	}

	// The proxy is 192.0.2.10. The client says that it is 198.51.100.7.
	for _, tc := range []struct {
		name, node string
		proxies    []string
		want       string
	}{
		{"no trusted proxy", "a1", nil, "192.0.2.10"},
		{"trusted proxy", "a2", []string{"192.0.2.10"}, "198.51.100.7"},
	} {
		config.Current.WebUI.TrustedProxies = tc.proxies
		call := func(handler http.HandlerFunc, method, path, body string) {
			t.Helper()
			r := httptest.NewRequest(method, path, strings.NewReader(body))
			r.RemoteAddr = "192.0.2.10:50123"
			r.Header.Set("X-Forwarded-For", "198.51.100.7")
			r = r.WithContext(context.WithValue(r.Context(), "userId", userID))
			r.SetPathValue("id", tc.node)
			w := httptest.NewRecorder()
			handler(w, r)
			if w.Code >= 300 {
				t.Fatalf("%s, %s %s: %d %s", tc.name, method, path, w.Code, w.Body)
			}
		}
		check := func(action string) {
			t.Helper()
			var got sql.NullString
			if err := db.QueryRow(`SELECT ip_address FROM audit WHERE id = (SELECT MAX(id) FROM audit WHERE action = ?)`, action).Scan(&got); err != nil {
				t.Fatalf("%s, %s: %v", tc.name, action, err)
			}
			if got.String != tc.want {
				t.Errorf("%s, %s: address %q, want %q", tc.name, action, got.String, tc.want)
			}
		}

		// The address was the one of the connection, with its port.
		call(CreateUserHandler(db), http.MethodPost, "/api/v1/users",
			`{"first_name":"C","last_name":"D","email":"`+tc.node+`@audit.local","password":"a-long-password","role":"user","is_active":"1"}`)
		check("create")
		// The address was empty.
		testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name) VALUES ('`+tc.node+`', 'node-`+tc.node+`')`)
		call(DeleteNodeHandler(db), http.MethodDelete, "/api/v1/agents/"+tc.node, "")
		check("trash")
	}
}

// TestAuditCallsUseTheClientAddress reads the code: an audit call of a handler must not have
// an empty address, nor the one of the connection, which is the proxy. Use auth.ClientIP.
func TestAuditCallsUseTheClientAddress(t *testing.T) {
	calls := 0
	for _, dir := range []string{".", "../web"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			fset := token.NewFileSet()
			parsed, err := parser.ParseFile(fset, file, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(parsed, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.SelectorExpr:
					// Anywhere, because the address can go through a variable.
					if n.Sel.Name == "RemoteAddr" {
						t.Errorf("%s: RemoteAddr is the address of the proxy, use auth.ClientIP", fset.Position(n.Pos()))
					}
				case *ast.CallExpr:
					fun, ok := n.Fun.(*ast.SelectorExpr)
					if !ok || !strings.HasPrefix(fun.Sel.Name, "InsertAudit") {
						return true
					}
					calls++
					if last, ok := n.Args[len(n.Args)-1].(*ast.BasicLit); ok && last.Value == `""` {
						t.Errorf("%s: audit without an address, use auth.ClientIP", fset.Position(n.Pos()))
					}
				}
				return true
			})
		}
	}
	if calls < 50 {
		t.Errorf("%d audit calls found: does this test still read the code?", calls)
	}
}
