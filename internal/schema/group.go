package schema

// Group is a deployment ring / group. A managed node belongs to exactly one
// effective group: a forced assignment if set, otherwise the first matching
// membership rule (see db.ResolveAgentGroup).
type Group struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Position    int    `json:"position"`
	// RuleCount is the number of membership rules attached to the group.
	RuleCount int `json:"rule_count,omitempty"`
	// MemberCount is the number of nodes currently resolved into the group.
	MemberCount int `json:"member_count,omitempty"`
	// Orphaned marks the built-in, virtual "Orphaned" group (id=0) that holds
	// every node whose effective group is nil (tagged but matching no rule). It
	// is never stored and cannot be deleted or edited.
	Orphaned bool `json:"orphaned,omitempty"`
	// Quarantine marks the built-in, virtual "Quarantine" group (id=-1) that
	// holds every node with no tag (R3). A quarantined node is NOT served any
	// configuration (the pull answers OK with no config), unlike the Orphaned
	// group which is served last. It is never stored and cannot be deleted.
	Quarantine bool `json:"quarantine,omitempty"`
}

// GroupRule is a membership rule that assigns nodes to a group based on a tag
// (key/value), optionally narrowed by a node-name regular expression ("both").
// A rule based on the node name only is NOT allowed: the node declares its own
// name at registration, so a bare name rule is trustable for nothing (R3).
type GroupRule struct {
	ID      int64 `json:"id"`
	GroupID int64 `json:"group_id"`
	// MatchOn is "tag" or "both". "name" is no longer accepted.
	MatchOn     string `json:"match_on"`
	NamePattern string `json:"name_pattern"`
	TagKey      string `json:"tag_key"`
	TagValue    string `json:"tag_value"`
	// Priority orders rule evaluation (ascending); the first matching rule wins.
	Priority int  `json:"priority"`
	Enabled  bool `json:"enabled"`
}

// GroupAssignment is a forced group binding for a single agent, which bypasses
// the auto-calculation from the membership rules. NodeName is joined from the
// agents table so a member can be identified by name, not only by agent id.
type GroupAssignment struct {
	AgentID   string `json:"agent_id"`
	NodeName  string `json:"node_name"`
	GroupID   int64  `json:"group_id"`
	GroupName string `json:"group_name"`
	Reason    string `json:"reason"`
	ForcedBy  string `json:"forced_by"`
	ForcedAt  string `json:"forced_at"`
	// Status is the node's configuration status relative to the group's
	// configuration: "pending" (recompile requested / not yet applied),
	// "ok" (applied successfully) or "ko" (apply failed).
	Status string `json:"status"`
}

// ResolvedGroup is the effective group of a node: a forced assignment if any,
// otherwise the first matching rule. Forced reports how the group was chosen.
type ResolvedGroup struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Position int    `json:"position"`
	Forced   bool   `json:"forced"`
}

// GroupOverlap is one node whose tags match the membership rules of more than one
// ring (SEC2/F31). Resolved is the ring the node lands in (the first match by
// matching priority); Others lists the other rings it also matches. High is true
// when the resolved ring is UPSTREAM of one of the others in the release order —
// i.e. the node is served from a ring that releases before another ring it also
// matches, so it is served before that upstream ring validated the version.
type GroupOverlap struct {
	AgentID  string   `json:"agent_id"`
	NodeName string   `json:"node_name"`
	Resolved string   `json:"resolved"`
	WinnerID int64    `json:"winner_id"`
	Others   []string `json:"others"`
	High     bool     `json:"high"`
}
