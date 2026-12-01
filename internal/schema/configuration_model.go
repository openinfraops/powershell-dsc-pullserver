package schema

import "time"

// ConfigurationModel represents a MOF configuration model
// property: name of the property
// value: value of the property
// mofFile: content of the MOF file (BLOB)
// uploadDate: upload date
type ConfigurationModel struct {
	ID           int64       `json:"id"`
	Name         string      `json:"name"`
	OriginalName *string     `json:"original_name,omitempty"`
	PreviousID   *int64      `json:"previous_id,omitempty"`
	UploadDate   time.Time   `json:"upload_date"`
	UploadedBy   string      `json:"uploaded_by"`
	MofFile      []byte      `json:"mof_file"`
	LastUsage    *time.Time  `json:"last_usage,omitempty"`
}
