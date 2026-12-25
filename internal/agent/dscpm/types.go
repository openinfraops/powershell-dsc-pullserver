package dscpm

// Wire types mirroring the MS-DSCPM JSON payloads. Field names and casing are
// fixed by the protocol and must not be renamed to Go conventions.

// RegisterRequest is the body of a registration (POST/PUT to the service root).
// Per §3.9 the client sends NodeName, LCMVersion, a registration message type
// and its certificate information. ConfigurationNames is optional and, when
// present, requests that the server bind the node to those configurations.
type RegisterRequest struct {
	AgentInformation        AgentInfo        `json:"AgentInformation"`
	RegistrationInformation RegistrationInfo `json:"RegistrationInformation"`
	ConfigurationNames      []string         `json:"ConfigurationNames,omitempty"`
}

// AgentInfo is the AgentInformation object during registration.
type AgentInfo struct {
	NodeName   string `json:"NodeName"`
	LCMVersion string `json:"LCMVersion"`
}

// RegistrationInfo carries the registration message type and certificate.
type RegistrationInfo struct {
	RegistrationMessageType string   `json:"RegistrationMessageType"`
	CertificateInformation  CertInfo `json:"CertificateInformation"`
}

// CertInfo is the CertificateInformation object carried during registration and
// certificate rotation (§3.12).
type CertInfo struct {
	Thumbprint   string `json:"Thumbprint"`
	Subject      string `json:"Subject"`
	Issuer       string `json:"Issuer"`
	NotBefore    string `json:"NotBefore"`
	NotAfter     string `json:"NotAfter"`
	PublicKey    string `json:"PublicKey,omitempty"`
	KeyAlgorithm string `json:"KeyAlgorithm,omitempty"`
}

// RegisterResponse is the server's answer to a registration: the assigned
// agent id.
type RegisterResponse struct {
	AgentId string `json:"AgentId"`
}

// ClientStatus is one entry of the GetDscAction request body (§3.10). Each
// entry tells the server the checksum of a configuration the node already has,
// so the server can answer "apply" or "no action".
type ClientStatus struct {
	Checksum          string `json:"Checksum"`
	ChecksumAlgorithm string `json:"ChecksumAlgorithm"`
	ConfigurationName string `json:"ConfigurationName"`
}

// GetDscActionRequest is the body of a GetDscAction request.
type GetDscActionRequest struct {
	ClientStatus []ClientStatus `json:"ClientStatus"`
}

// ActionDetail describes the status of one configuration in the response.
type ActionDetail struct {
	ConfigurationName string `json:"ConfigurationName"`
	Status            string `json:"Status"`
}

// GetDscActionResponse is the server's answer to GetDscAction (§3.10).
// NodeStatus is one of "OK" (no action), "Apply" or "Reboot" and Details lists
// per-configuration status.
type GetDscActionResponse struct {
	NodeStatus string         `json:"NodeStatus"`
	Details    []ActionDetail `json:"Details"`
}

// KeyValue is a name/value pair in a report's AdditionalData.
type KeyValue struct {
	Key   string `json:"Key"`
	Value string `json:"Value"`
}

// Report is the body of a SendReport request (§3.11). It mirrors the server's
// DscReport schema.
type Report struct {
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

// RotationRequest is the body of a CertificateRotation request (§3.12). The new
// certificate is nested under RotationInformation.CertificateInformation; the
// server also accepts a flat CertificateInformation for backward compatibility.
type RotationRequest struct {
	RotationInformation    RotationInfo `json:"RotationInformation,omitempty"`
	CertificateInformation CertInfo     `json:"CertificateInformation,omitempty"`
}

// RotationInfo wraps the new certificate information.
type RotationInfo struct {
	CertificateInformation CertInfo `json:"CertificateInformation"`
}
