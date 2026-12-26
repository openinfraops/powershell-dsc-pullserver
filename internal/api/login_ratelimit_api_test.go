package api

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"golang.org/x/crypto/bcrypt"
)

// loginLab returns a login handler over a database with two local accounts, and a
// function that posts credentials from one client address.
func loginLab(t *testing.T) (*sql.DB, func(user, password string) int) {
	t.Helper()
	db := setupMigratedAPI(t)
	config.Current.WebUI.SharedAccessSecret = "login-lab-shared-secret-0123456789abcdef"
	for _, u := range []string{"victim@example.test", "me@example.test"} {
		hash, err := bcrypt.GenerateFromPassword([]byte("right-"+u), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO users (first_name, last_name, email, password_hash, role, is_active) VALUES ('a', 'b', ?, ?, 'user', 1)`, u, string(hash)); err != nil {
			t.Fatal(err)
		}
	}
	h := LoginHandler(db)
	return db, func(user, password string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/login",
			strings.NewReader(`{"username":"`+user+`","password":"`+password+`"}`))
		w := httptest.NewRecorder()
		h(w, req)
		return w.Code
	}
}

// Signing in with one's own account must not reset the attempts made on another.
func TestLoginOwnAccountDoesNotResetLimit(t *testing.T) {
	_, login := loginLab(t)
	checked := 0
	for i := 0; i < 5; i++ {
		for j := 0; j < 4; j++ {
			if login("victim@example.test", "wrong") == http.StatusUnauthorized {
				checked++
			}
		}
		login("me@example.test", "right-me@example.test")
	}
	if checked != 5 {
		t.Fatalf("%d wrong passwords were checked, want 5", checked)
	}
}

// Simultaneous wrong passwords must not all pass before the first is recorded.
func TestLoginParallelFailuresRespectLimit(t *testing.T) {
	_, login := loginLab(t)
	codes := loginTogether(login, 40, "victim@example.test", "wrong")
	if codes[http.StatusUnauthorized] != 5 || codes[http.StatusTooManyRequests] != 35 {
		t.Fatalf("answers = %v, want 5 x 401 and 35 x 429", codes)
	}
}

// Valid users sharing one address must all get in, even at the same moment.
func TestLoginParallelSuccessesAreNotRefused(t *testing.T) {
	_, login := loginLab(t)
	codes := loginTogether(login, 40, "me@example.test", "right-me@example.test")
	if codes[http.StatusOK] != 40 {
		t.Fatalf("answers = %v, want 40 x 200", codes)
	}
}

// A database error is not a wrong password: it must not use up attempts.
func TestLoginDatabaseErrorUsesNoAttempt(t *testing.T) {
	db, login := loginLab(t)
	if _, err := db.Exec(`ALTER TABLE users RENAME TO users_away`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		if code := login("me@example.test", "x"); code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", code)
		}
	}
}

func loginTogether(login func(user, password string) int, n int, user, password string) map[int]int {
	codes := map[int]int{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			code := login(user, password)
			mu.Lock()
			codes[code]++
			mu.Unlock()
		}()
	}
	close(start)
	wg.Wait()
	return codes
}
