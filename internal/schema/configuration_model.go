package schema

import "time"

// ConfigurationModel represents a MOF configuration model
// property: name of the property
// value: value of the property
// mofFile: content of the MOF file (BLOB)
// uploadDate: upload date
type ConfigurationModel struct {
	ID           int64     `json:"id"`
	Name         string    `json:"name"`
	OriginalName *string   `json:"original_name,omitempty"`
	PreviousID   *int64    `json:"previous_id,omitempty"`
	UploadDate   time.Time `json:"upload_date"`
	UploadedBy   string    `json:"uploaded_by"`
	MofFile      []byte    `json:"mof_file"`
	// MofSHA256 is the uppercase hex SHA-256 of MofFile, stored at publication
	// (migration 0003, item 8) so the gate read path and GetDscAction stop
	// re-reading/re-hashing the blob. Nullable in the DB; a NULL/empty value is
	// lazily repaired on first read (see currentChecksumForConfig).
	MofSHA256 string     `json:"mof_sha256,omitempty"`
	LastUsage *time.Time `json:"last_usage,omitempty"`
}
