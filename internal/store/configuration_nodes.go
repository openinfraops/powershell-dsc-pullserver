package store

import (
	"crypto/sha1"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
)

// ListNodeCompilationContextsWithAgentIDs returns the nodes of a complete compilation, and the
// agent_id of each name in lower case. A name gives one MOF: a pre-enrolment is left out
// when an active node has its name, whatever the case (#139).
func ListNodeCompilationContextsWithAgentIDs(database *sql.DB, driver string) ([]service.NodeCompilationContext, map[string]string, error) {
	rows, err := database.Query(`SELECT agent_id, node_name, certificate_der, certificate_thumbprint FROM agents WHERE node_name IS NOT NULL AND node_name <> '' AND deleted_at IS NULL ORDER BY node_name`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	type nodeAgent struct {
		agentID   string
		nodeName  string
		certDER   *string
		certThumb *string
	}
	var agents []nodeAgent
	active := map[string]bool{} // names of the nodes that registered, in lower case
	for rows.Next() {
		var agent nodeAgent
		if err := rows.Scan(&agent.agentID, &agent.nodeName, &agent.certDER, &agent.certThumb); err != nil {
			return nil, nil, err
		}
		agents = append(agents, agent)
		if !IsPreEnrolment(agent.agentID) {
			active[strings.ToLower(strings.TrimSpace(agent.nodeName))] = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, nil, err
	}

	contexts := make([]service.NodeCompilationContext, 0)
	agentIDs := make(map[string]string)
	var leftOut []string // names of the pre-enrolments that are not compiled
	for _, agent := range agents {
		// SEC2/F5 (R7): a node name becomes a filesystem path and is handed to
		// the compiler, so a name that is not safe (path separators, traversal,
		// non-ASCII, too long) must never reach the compiler. Skip it — the whole
		// run must NOT abort — and record a compile.node_name_refused audit so an
		// operator can find and fix it. The name is sanitized/truncated for the
		// audit so it cannot inject log/audit content.
		if !service.ValidNodeName(agent.nodeName) {
			logs.Warnf("[CONFIGURATION REPO] Refusing unsafe node name for compilation; agent_id=%q node_name=%q", agent.agentID, agent.nodeName)
			_ = InsertAudit(database, driver, agent.agentID, "compile.node_name_refused", "agent",
				fmt.Sprintf("unsafe node_name=%s (agent_id=%s)", sanitizeNodeName(agent.nodeName), agent.agentID), "")
			continue
		}
		key := strings.ToLower(strings.TrimSpace(agent.nodeName))
		if IsPreEnrolment(agent.agentID) && active[key] {
			leftOut = append(leftOut, agent.nodeName)
			continue
		}
		tags, err := GetLegacyCompilationTags(database, agent.agentID)
		if err != nil {
			return nil, nil, err
		}
		context := service.NodeCompilationContext{NodeName: agent.nodeName, Tags: tags}
		if certDER := validCurrentCertificateDER(agent.certDER, agent.certThumb); certDER != "" {
			context.CertificateDER = certDER
		}
		contexts = append(contexts, context)
		agentIDs[key] = agent.agentID
	}
	logPreEnrolmentsLeftOut(leftOut)
	return contexts, agentIDs, nil
}

// logPreEnrolmentsLeftOut writes one line, with the first names only: a script can pre-enrol
// its whole inventory again at each run.
func logPreEnrolmentsLeftOut(names []string) {
	if len(names) == 0 {
		return
	}
	first := make([]string, 0, 10)
	for _, name := range names[:min(len(names), cap(first))] {
		first = append(first, sanitizeNodeName(name))
	}
	more := ""
	if len(names) > len(first) {
		more = ", ..."
	}
	logs.Warnf("[CONFIGURATION REPO] %d pre-enrolment(s) not compiled, because an active node has the same name: %s%s", len(names), strings.Join(first, ", "), more)
}

// sanitizeNodeName makes a node name safe for a free-text audit detail: it strips
// control characters and truncates it to a bounded length (runes, so a multi-byte
// character is never split in the middle).
func sanitizeNodeName(s string) string {
	s = logs.SanitizeLogMessage(s)
	runes := []rune(s)
	if len(runes) > 80 {
		return string(runes[:80])
	}
	return s
}

// GetAgentCurrentCertificateDER returns the DER (base64) of an agent's CURRENT
// certificate, if it is valid (consistent thumbprint). Otherwise "" (the
// compiler must not inject a credential for this node). Used by the per-node
// compilation trigger (compileNodeConfig).
func GetAgentCurrentCertificateDER(database *sql.DB, agentID string) (string, error) {
	var derB64, thumb sql.NullString
	if err := database.QueryRow(`SELECT certificate_der, certificate_thumbprint FROM agents WHERE agent_id = ?`, agentID).Scan(&derB64, &thumb); err != nil {
		return "", err
	}
	var derPtr, thumbPtr *string
	if derB64.Valid {
		derPtr = &derB64.String
	}
	if thumb.Valid {
		thumbPtr = &thumb.String
	}
	return validCurrentCertificateDER(derPtr, thumbPtr), nil
}

// validCurrentCertificateDER returns the DER (base64) if, and only if, it
// matches the node's CURRENT certificate (its SHA-1 thumbprint equals the one
// stored in certificate_thumbprint). After a forced rotation, certificate_der
// remains the OLD certificate while certificate_thumbprint has been updated: it
// then returns "" so the compiler does NOT inject a credential (otherwise the
// MOF would be encrypted with a key the node no longer holds).
func validCurrentCertificateDER(derB64, thumbprint *string) string {
	if derB64 == nil || thumbprint == nil || strings.TrimSpace(*derB64) == "" || strings.TrimSpace(*thumbprint) == "" {
		return ""
	}
	der, err := base64.StdEncoding.DecodeString(*derB64)
	if err != nil {
		return ""
	}
	sum := sha1.Sum(der)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimSpace(*thumbprint)) {
		return ""
	}
	return *derB64
}

func GetLegacyCompilationTags(database *sql.DB, agentID string) (map[string][]string, error) {
	tags, err := GetAgentTags(database, agentID)
	if err != nil {
		return nil, err
	}
	compilationTags := legacyNodeTags(tags)
	resolvedProperties := 0
	propertyRows, err := database.Query(`
SELECT p.name, np.value
FROM node_properties np
JOIN properties p ON p.id = np.property_id
		WHERE np.node_id = ?`, agentID)
	if err != nil {
		return nil, err
	}
	defer propertyRows.Close()
	for propertyRows.Next() {
		var propertyName, value string
		if err := propertyRows.Scan(&propertyName, &value); err != nil {
			return nil, err
		}
		key := legacyNodeTagKey(propertyName)
		if existingValues := compilationTags[key]; len(existingValues) > 0 {
			continue
		}
		compilationTags[key] = []string{value}
		resolvedProperties++
	}
	if err := propertyRows.Err(); err != nil {
		return nil, err
	}
	logs.Infof("[CONFIGURATION REPO] Node properties resolved; agent_id=%q count=%d tags=%v", agentID, resolvedProperties, compilationTags)
	return compilationTags, nil
}

func legacyNodeTags(tags map[string][]string) map[string][]string {
	normalized := make(map[string][]string, len(tags))
	for key, values := range tags {
		canonical := legacyNodeTagKey(key)
		normalized[canonical] = append(normalized[canonical], values...)
	}
	for key, values := range normalized {
		seen := make(map[string]bool, len(values))
		unique := values[:0]
		for _, value := range values {
			value = strings.TrimSpace(value)
			if value != "" && !seen[value] {
				seen[value] = true
				unique = append(unique, value)
			}
		}
		normalized[key] = unique
	}
	return normalized
}

func legacyNodeTagKey(key string) string {
	aliases := map[string]string{
		"os": "OS", "operatingsystem": "OS",
		"environment": "Environnement", "environnement": "Environnement",
		"application": "Application",
		"component":   "Composant", "composant": "Composant",
		"hostgroup": "Hostgroup", "hostgroups": "Hostgroup",
	}
	if canonical, ok := aliases[strings.ToLower(strings.TrimSpace(key))]; ok {
		return canonical
	}
	return key
}
