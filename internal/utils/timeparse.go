package utils

import "time"

// ParseTimeFlexible handles several date formats (SQLite, ISO8601, etc.)
func ParseTimeFlexible(s string) time.Time {
       if s == "" {
               return time.Time{}
       }
       // Try classic format
       if t, err := time.Parse("2006-01-02 15:04:05", s); err == nil {
               return t
       }
       // Try ISO8601 format (with T and Z)
       if t, err := time.Parse(time.RFC3339, s); err == nil {
               return t
       }
       // Try format without Z
       if t, err := time.Parse("2006-01-02T15:04:05", s); err == nil {
               return t
       }
       return time.Time{}
}