package schema

type Agent struct {
	AgentId string `json:"agent_id"`
	// InternalDscID never changes, while AgentId does when a pre-enrolled node
	// registers or when a node registers again with another identity.
	InternalDscID *string `json:"internal_dsc_id,omitempty"`
	NodeName      string  `json:"node_name"`
	// Group is the node's effective deployment group (forced or rule-derived),
	// nil when the node is not in any group.
	Group                 *ResolvedGroup      `json:"group,omitempty"`
	LCMVersion            *string             `json:"lcm_version,omitempty"`
	RegistrationType      *string             `json:"registration_type,omitempty"`
	CertificateThumbprint *string             `json:"certificate_thumbprint,omitempty"`
	CertificateSubject    *string             `json:"certificate_subject,omitempty"`
	CertificateIssuer     *string             `json:"certificate_issuer,omitempty"`
	CertificateNotBefore  *string             `json:"certificate_notbefore,omitempty"`
	CertificateNotAfter   *string             `json:"certificate_notafter,omitempty"`
	CertificatePublicKey  *string             `json:"certificate_public_key,omitempty"`
	CertificateKeyAlg     *string             `json:"certificate_key_algorithm,omitempty"`
	RegisteredAt          *string             `json:"registered_at,omitempty"`
	LastCommunication     string              `json:"last_communication"`
	HasErrorLastReport    bool                `json:"has_error_last_report"`
	Configurations        []string            `json:"configurations,omitempty"`
	Tags                  map[string][]string `json:"tags,omitempty"`
	// PendingReregistration is set when a re-registration awaits approval.
	PendingReregistration *PendingReregistration `json:"pending_reregistration,omitempty"`
	State                 *string                `json:"state,omitempty"`
	// ConfigApplyState is the deployment status of the node relative to the
	// current target configuration: applied | pending | failed | unknown. It is
	// kept SEPARATE from State (the last report result); see migration 0003.
	ConfigApplyState *string `json:"config_apply_state,omitempty"`
	// ConfigApplyCheckedAt is the timestamp (UTC) of the last config_apply_state
	// transition.
	ConfigApplyCheckedAt *string `json:"config_apply_checked_at,omitempty"`
	// Deployment is the deployment situation shown to operators (status, reason,
	// target / served / applied versions, last report); see
	// store.DeploymentStatuses.
	Deployment        interface{} `json:"deployment,omitempty"`
	NeedsRecompile    bool        `json:"needs_recompile"`
	ForceCertRotation bool        `json:"force_cert_rotation"`
	// RebootPending reports whether the node requested a reboot during its last
	// report (derived from reports.reboot_requested).
	RebootPending bool `json:"reboot_pending"`
	// RebootPendingSince is the timestamp of the first report of the current
	// series of reboot requests (nil if never pending).
	RebootPendingSince *string `json:"reboot_pending_since,omitempty"`
	// RebootRequestedBy identifies the resource that requested the reboot
	// (ModuleName|SourceInfo:ResourceId), nil if unknown.
	RebootRequestedBy *string `json:"reboot_requested_by,omitempty"`
	// RebootLoop is true when the node requested a reboot over N consecutive
	// reports (configurable threshold).
	RebootLoop bool `json:"reboot_loop"`
	// RebootRequestCount is the number of consecutive reports with a reboot
	// request.
	RebootRequestCount int     `json:"reboot_request_count"`
	DeletedAt          *string `json:"deleted_at,omitempty"`
	DeletedBy          *string `json:"deleted_by,omitempty"`
	// Persistent marks a persistent node subject to the re-registration policy
	// (#87). Such a node cannot be re-registered without honoring the configured
	// mode (deny/approval/proof/window/allow).
	Persistent bool `json:"persistent"`
	// ReregistrationWindowUntil is the upper bound (UTC) of a re-registration
	// window opened by an admin (window mode of #87).
	ReregistrationWindowUntil *string `json:"reregistration_window_until,omitempty"`
	// Maintenance marks a node frozen by an admin: it keeps its current
	// configuration but is never assigned a new/updated one (GetDscAction
	// answers OK while in maintenance).
	Maintenance bool `json:"maintenance"`
	// MaintenanceReason is the admin-supplied justification for the freeze.
	MaintenanceReason *string `json:"maintenance_reason,omitempty"`
	// MaintenanceSince is the timestamp (UTC) the node entered maintenance.
	MaintenanceSince *string `json:"maintenance_since,omitempty"`
}

// PendingReregistration describes a re-registration that awaits approval.
type PendingReregistration struct {
	NewAgentID            string `json:"new_agent_id"`
	NodeName              string `json:"node_name"`
	CertificateThumbprint string `json:"certificate_thumbprint"`
	CertificateSubject    string `json:"certificate_subject"`
	IPAddress             string `json:"ip_address"`
	RequestedAt           string `json:"requested_at"`
}
