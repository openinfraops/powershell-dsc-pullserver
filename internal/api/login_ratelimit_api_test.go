package api

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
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

// People behind one address: the typing errors of some do not lock the others out.
func TestLoginSharedAddressIsNotLockedByTypos(t *testing.T) {
	_, login := loginLab(t)
	for i := 0; i < 10; i++ {
		login(fmt.Sprintf("colleague%d@example.test", i), "typo")
	}
	if code := login("me@example.test", "right-me@example.test"); code != http.StatusOK {
		t.Fatalf("valid login after 10 typing errors of others: status %d, want 200", code)
	}
}

// Trying many accounts from one address is limited too.
func TestLoginManyAccountsFromOneAddress(t *testing.T) {
	_, login := loginLab(t)
	checked := 0
	for i := 0; i < 40; i++ {
		if login(fmt.Sprintf("account%d@example.test", i), "guess") == http.StatusUnauthorized {
			checked++
		}
	}
	if checked != 20 {
		t.Fatalf("%d attempts were checked, want 20", checked)
	}
}

func TestLoginIPv6NetworkIsOneClient(t *testing.T) {
	db, _ := loginLab(t)
	h := LoginHandler(db)
	checked := 0
	for i := 1; i <= 30; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/login", strings.NewReader(`{"username":"victim@example.test","password":"wrong"}`))
		req.RemoteAddr = fmt.Sprintf("[2001:db8::%x]:4242", i)
		w := httptest.NewRecorder()
		h(w, req)
		if w.Code == http.StatusUnauthorized {
			checked++
		}
	}
	if checked != 5 {
		t.Fatalf("%d wrong passwords were checked from one /64 network, want 5", checked)
	}
}

// An anonymous request must not write what it wants into the audit log.
func TestLoginRequestSizeIsLimited(t *testing.T) {
	db, login := loginLab(t)
	for size, want := range map[int]int{256: http.StatusBadRequest, 1 << 20: http.StatusRequestEntityTooLarge} {
		if code := login(strings.Repeat("a", size), "x"); code != want {
			t.Fatalf("name of %d bytes: status %d, want %d", size, code, want)
		}
	}
	var rows int
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("audit rows = %d (%v), want 0", rows, err)
	}
}

// The password is changed while the former one is being checked.
func TestLoginDuringPasswordChangeOpensNoSession(t *testing.T) {
	db, login := loginLab(t)
	// A cost that keeps the check running while the password changes.
	hash, err := bcrypt.GenerateFromPassword([]byte("former"), 12)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE users SET password_hash = ? WHERE email = 'me@example.test'`, string(hash)); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := db.QueryRow(`SELECT id FROM users WHERE email = 'me@example.test'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	code := make(chan int)
	go func() { code <- login("me@example.test", "former") }()
	time.Sleep(50 * time.Millisecond)
	if err := store.ChangePassword(db, store.PasswordChange{UserID: id, NewHash: "another-hash"}); err != nil {
		t.Fatal(err)
	}
	if got := <-code; got != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", got)
	}
	var sessions int
	if err := db.QueryRow(`SELECT COUNT(*) FROM user_sessions`).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("sessions = %d (%v), want 0", sessions, err)
	}
}

func TestLoginAuditGivesClientAddress(t *testing.T) {
	db, login := loginLab(t)
	config.Current.WebUI.TrustedProxies = nil
	login("me@example.test", "right-me@example.test")
	var ip string
	// httptest requests come from 192.0.2.1:1234.
	if err := db.QueryRow(`SELECT ip_address FROM audit WHERE action = 'login' AND user_email = 'me@example.test'`).Scan(&ip); err != nil || ip != "192.0.2.1" {
		t.Fatalf("address of the login = %q (%v), want 192.0.2.1", ip, err)
	}
}
