package auth

import (
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// Session is a validated console session. The account data come from the database,
// not from the token: the token only names the session.
type Session struct {
	store.SessionAccount
	ID         string
	FromCookie bool
	Claims     jwt.MapClaims
}

// sessionToken returns the console token of a request: the jwt_token cookie, else
// an "Authorization: Bearer" header. Every check must read it here, so that they
// all judge the same token when a request carries several.
func sessionToken(r *http.Request) (token string, fromCookie bool) {
	if c, err := r.Cookie("jwt_token"); err == nil && c.Value != "" {
		return c.Value, true
	}
	token, _ = strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if token == r.Header.Get("Authorization") {
		return "", false
	}
	return token, false
}

// FromConsole tells whether a request that the middleware accepted was authenticated by
// the cookie of the console, and not by an API token or a session in a header.
func FromConsole(r *http.Request) bool {
	_, fromCookie := sessionToken(r)
	return fromCookie
}

// ResolveSession is the only validation of a console session: signature, expiry,
// SAML trust, session still open on the server, account active. On refusal it
// returns one of the AuthReject* reasons; the session is then nil, except for an
// inactive account, where it only serves to name the account in the audit.
func ResolveSession(r *http.Request, db *sql.DB, appCfg *config.AppConfig) (*Session, string) {
	token, fromCookie := sessionToken(r)
	if token == "" {
		return nil, AuthRejectMissing
	}
	claims, reason := parseSessionToken(token, appCfg)
	if reason != "" {
		return nil, reason
	}
	// Refuse a SAML session when SAML was disabled at runtime or its IdP changed.
	if SamlIssuedSessionRevoked(claims) {
		return nil, AuthRejectSamlRevoked
	}
	s := &Session{FromCookie: fromCookie, Claims: claims}
	if s.ID, _ = claims["sid"].(string); s.ID == "" {
		// Issued before the sessions were recorded on the server.
		return nil, AuthRejectSessionEnded
	}
	var err error
	if s.SessionAccount, err = store.GetSessionAccount(db, s.ID); errors.Is(err, sql.ErrNoRows) {
		return nil, AuthRejectSessionEnded
	} else if err != nil {
		slog.Error("read console session", "error", err)
		return nil, AuthRejectUnavailable
	}
	if !s.Active {
		return s, AuthRejectInactiveUser
	}
	return s, ""
}

func parseSessionToken(raw string, appCfg *config.AppConfig) (jwt.MapClaims, string) {
	secret := ResolveJWTSecret(appCfg)
	if secret == "" {
		return nil, AuthRejectInvalidSig
	}
	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(raw, claims, func(*jwt.Token) (interface{}, error) {
		return []byte(secret), nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithExpirationRequired())
	switch {
	case errors.Is(err, jwt.ErrTokenExpired):
		return nil, AuthRejectExpired
	case err != nil:
		return nil, AuthRejectInvalidSig
	}
	return claims, ""
}

// EndRequestSession ends, on the server, the console session a request carries. A
// request without a valid token has nothing to end.
func EndRequestSession(r *http.Request, db *sql.DB, appCfg *config.AppConfig) error {
	token, _ := sessionToken(r)
	claims, reason := parseSessionToken(token, appCfg)
	if reason != "" {
		return nil
	}
	id, _ := claims["sid"].(string)
	return store.EndUserSession(db, id)
}

// IssuedToken is a signed console token with its idle and absolute expiry.
type IssuedToken struct {
	Signed     string
	Expires    time.Time
	MaxExpires time.Time
}

// LoginProof is what a login was accepted on. Exactly one field is set.
type LoginProof struct {
	PasswordHash string // hash the password was checked against
	SAMLIssuer   string // IdP entity ID of the assertion
}

// OpenSession records a new console session for an account and signs its token.
// It returns store.ErrAccountChanged when the account no longer allows this login.
func OpenSession(db *sql.DB, account store.SessionAccount, proof LoginProof, appCfg *config.AppConfig) (IssuedToken, error) {
	now := time.Now()
	id, err := store.CreateUserSession(db, account.UserID, proof.PasswordHash, sessionEnd(now, appCfg))
	if err != nil {
		return IssuedToken{}, err
	}
	claims := jwt.MapClaims{"sid": id}
	if proof.SAMLIssuer != "" {
		// Lets disabling SAML or changing the IdP revoke the session at request
		// time (see SamlIssuedSessionRevoked).
		claims["src"], claims["saml_issuer"] = "saml", proof.SAMLIssuer
	}
	return signSession(claims, account, now, now, appCfg)
}

// RenewSession signs a new token for the same session: same absolute start, fresh
// idle window, current e-mail and role.
func RenewSession(s *Session, appCfg *config.AppConfig) (IssuedToken, error) {
	_, authTime, _ := SessionTimesOfClaims(s.Claims, appCfg)
	claims := jwt.MapClaims{}
	for _, k := range []string{"sid", "src", "saml_issuer"} {
		if v, ok := s.Claims[k]; ok {
			claims[k] = v
		}
	}
	return signSession(claims, s.SessionAccount, authTime, time.Now(), appCfg)
}

func signSession(claims jwt.MapClaims, account store.SessionAccount, authTime, now time.Time, appCfg *config.AppConfig) (IssuedToken, error) {
	secret := ResolveJWTSecret(appCfg)
	if secret == "" {
		return IssuedToken{}, errors.New("missing shared_secret")
	}
	t := IssuedToken{Expires: SessionExpiry(now, authTime, appCfg), MaxExpires: sessionEnd(authTime, appCfg)}
	claims["sub"], claims["role"] = account.Email, account.Role
	claims["exp"], claims["auth_time"], claims["iat"] = t.Expires.Unix(), authTime.Unix(), now.Unix()
	var err error
	t.Signed, err = jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(secret))
	return t, err
}

// sessionEnd returns the absolute end of a session started at authTime.
func sessionEnd(authTime time.Time, appCfg *config.AppConfig) time.Time {
	return authTime.Add(time.Duration(appCfg.WebUI.SessionMaxHoursValue()) * time.Hour)
}

// SessionExpiry returns the expiry of a console token issued at now for a session
// started at authTime: the idle window, never beyond the absolute maximum.
func SessionExpiry(now, authTime time.Time, appCfg *config.AppConfig) time.Time {
	exp := now.Add(time.Duration(appCfg.WebUI.SessionIdleMinutesValue()) * time.Minute)
	if maxExp := sessionEnd(authTime, appCfg); exp.After(maxExp) {
		return maxExp
	}
	return exp
}

// SessionTimesOfClaims returns the exp and auth_time (the absolute session
// start, set at login) of a validated token, plus the absolute maximum expiry
// (auth_time + session_max_hours). A token issued before this release has no
// auth_time claim: the absolute window is anchored at now, so the maximum still
// applies from the first check after the upgrade.
func SessionTimesOfClaims(claims jwt.MapClaims, appCfg *config.AppConfig) (exp, authTime, maxExp time.Time) {
	now := time.Now()
	exp = now
	if v, ok := claims["exp"].(float64); ok {
		exp = time.Unix(int64(v), 0)
	}
	authTime = now
	if v, ok := claims["auth_time"].(float64); ok {
		authTime = time.Unix(int64(v), 0)
	}
	maxExp = sessionEnd(authTime, appCfg)
	return
}
