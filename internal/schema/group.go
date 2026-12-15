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
	// every node whose effective group is nil. It is never stored and cannot be
	// deleted or edited.
	Orphaned bool `json:"orphaned,omitempty"`
}

// GroupRule is a membership rule that assigns nodes to a group based on the
// node name (a regular expression), a tag (key/value), or both.
type GroupRule struct {
	ID      int64 `json:"id"`
	GroupID int64 `json:"group_id"`
	// MatchOn is "name", "tag" or "both".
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
