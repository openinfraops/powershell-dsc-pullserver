package schema

// For SQL insert/read (with JSON for the arrays)
type DscReportDB struct {
	ID                  int64  // id in the database
	AgentId             string
	JobId               string
	ReportFormatVersion string
	OperationType       string
	RefreshMode         string
	Status              string
	StartTime           string
	EndTime             string
	RebootRequested     string
	Errors              string // JSON array
	StatusData          string // JSON array
	AdditionalData      string // JSON array
	MofApplied          int    // 0 or 1: whether a MOF was applied
	CreatedAt           string
	RawJson             string
}
