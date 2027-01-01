package schema

type APIToken struct {
	ID        int64   `json:"id"`
	UserID    int64   `json:"user_id"`
	Label     string  `json:"label"`
	IsActive  bool    `json:"is_active"`
	CreatedAt string  `json:"created_at"`
	RevokedAt *string `json:"revoked_at"`
	// ExpiresAt is the end of the token, LastUsedAt its last use, to within an hour.
	ExpiresAt  *string `json:"expires_at"`
	LastUsedAt *string `json:"last_used_at"`
	// Legacy marks a token that predates the indexed SHA-256 lookup: it carries
	// no token_sha256 digest and, with the bcrypt verification path retired, can
	// no longer be validated. Such tokens are revoked on upgrade and the operator
	// must create a new one.
	Legacy bool `json:"legacy"`
}
