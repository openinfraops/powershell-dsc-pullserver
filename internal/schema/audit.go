package schema

// Audit represents a user audit entry
type Audit struct {
	ID         int64  // id in the database
	UserEmail  string // user email (nullable)
	Action     string // action type
	Target     string // action target (nullable)
	Details    string // details or JSON (nullable)
	IPAddress  string // IP address (nullable)
	CreatedAt  string // timestamp
}
