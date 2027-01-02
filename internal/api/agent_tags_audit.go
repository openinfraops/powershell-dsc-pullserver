package api

import (
	"database/sql"
	"strings"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// tagValuesForAudit returns the current values of a tag key for an agent, as a
// readable string for an audit message ("none" if the key does not exist yet).
// Useful for tracing the before/after value of a tag, especially the
// "environment" key.
func tagValuesForAudit(database *sql.DB, agentId, key string) string {
	tags, err := store.GetAgentTags(database, agentId)
	if err != nil {
		return "unknown"
	}
	vals := tags[key]
	if len(vals) == 0 {
		return "none"
	}
	return strings.Join(vals, ", ")
}

// allTagsForAudit returns all the tags of an agent as a readable string
// ("key=value, key2=value2", "none" if none), for auditing a global tag
// deletion.
func allTagsForAudit(database *sql.DB, agentId string) string {
	tags, err := store.GetAgentTags(database, agentId)
	if err != nil {
		return "unknown"
	}
	if len(tags) == 0 {
		return "none"
	}
	var parts []string
	for k, vals := range tags {
		for _, v := range vals {
			parts = append(parts, k+"="+v)
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}
