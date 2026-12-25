// Package report maps engine results to the SendReport JSON (WP9).
package report

import (
	"fmt"
	"time"
)

// Status values of a report. The server knows only these two: it marks a node as
// failed for any status other than Success.
const (
	StatusSuccess = "Success"
	StatusFailed  = "Failure"
)

// Result is the engine outcome mapped to a report.
type Result struct {
	// JobId correlates this report (fresh UUID, or the run id).
	JobId string
	// OperationType is "Consistency" or "Initial".
	OperationType string
	// Status is one of the Status* constants.
	Status string
	// RebootRequested is whether the applied configuration requested a reboot.
	RebootRequested bool
	// Errors are the failures, if any.
	Errors []string
	// StatusData are the per-resource result strings (JSON blobs).
	StatusData []string
	// AdditionalData are extra key/value pairs (e.g. applied checksum).
	AdditionalData []KeyValue
	// RefreshMode is "Pull".
	RefreshMode string
	// ReportFormatVersion is the DSCPM report schema version ("2.0").
	ReportFormatVersion string
}

// KeyValue is one additional data entry.
type KeyValue struct {
	Key   string
	Value string
}

// Map builds the wire Report from a Result plus the run timestamps and the
// applied configuration name. It is the single place that turns engine state
// into the SendReport payload so the protocol shape is not scattered.
func Map(res Result, configName, appliedChecksum string, start, end time.Time) WireReport {
	// Fail closed: only the exact value Success is a success.
	status := StatusFailed
	if res.Status == StatusSuccess {
		status = StatusSuccess
	}
	refreshMode := res.RefreshMode
	if refreshMode == "" {
		refreshMode = "Pull"
	}
	version := res.ReportFormatVersion
	if version == "" {
		version = "2.0"
	}
	rep := WireReport{
		JobId:               res.JobId,
		OperationType:       res.OperationType,
		RefreshMode:         refreshMode,
		Status:              status,
		ReportFormatVersion: version,
		StartTime:           start.UTC().Format(time.RFC3339),
		EndTime:             end.UTC().Format(time.RFC3339),
		RebootRequested:     res.RebootRequested,
		Errors:              notNil(res.Errors),
		StatusData:          notNil(res.StatusData),
	}
	for _, kv := range res.AdditionalData {
		rep.AdditionalData = append(rep.AdditionalData, KeyValue{Key: kv.Key, Value: kv.Value})
	}
	if appliedChecksum != "" {
		rep.AdditionalData = append(rep.AdditionalData, KeyValue{Key: "Checksum", Value: appliedChecksum})
	}
	if configName != "" {
		rep.AdditionalData = append(rep.AdditionalData, KeyValue{Key: "ConfigurationName", Value: configName})
	}
	return rep
}

// notNil keeps an empty list serialised as [] and never as null.
func notNil(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

// WireReport is the exact JSON shape the server expects for SendReport. Field
// names and casing are fixed by the protocol.
type WireReport struct {
	JobId               string     `json:"JobId"`
	OperationType       string     `json:"OperationType,omitempty"`
	RefreshMode         string     `json:"RefreshMode,omitempty"`
	Status              string     `json:"Status,omitempty"`
	ReportFormatVersion string     `json:"ReportFormatVersion"`
	StartTime           string     `json:"StartTime,omitempty"`
	EndTime             string     `json:"EndTime,omitempty"`
	RebootRequested     bool       `json:"RebootRequested"`
	Errors              []string   `json:"Errors"`
	StatusData          []string   `json:"StatusData"`
	AdditionalData      []KeyValue `json:"AdditionalData"`
}

// NewResult returns a Result with the default refresh mode and format version.
func NewResult(jobID, operationType string) Result {
	return Result{
		JobId:               jobID,
		OperationType:       operationType,
		RefreshMode:         "Pull",
		ReportFormatVersion: "2.0",
	}
}

// FromError builds a Result from a set of errors.
func FromError(jobID, operationType string, errs []string) Result {
	r := NewResult(jobID, operationType)
	r.Status = StatusFailed
	r.Errors = errs
	return r
}

// String is the report's stable summary for logs/status.
func (w WireReport) String() string {
	return fmt.Sprintf("report job=%s status=%s reboot=%v", w.JobId, w.Status, w.RebootRequested)
}
