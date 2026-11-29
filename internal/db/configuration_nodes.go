package db

import (
	"crypto/sha1"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"

	"go-dsc-pull/internal/logs"
	"go-dsc-pull/internal/service"
)

func ListNodeCompilationContextsWithAgentIDs(database *sql.DB) ([]service.NodeCompilationContext, map[string]string, error) {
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
	for rows.Next() {
		var agent nodeAgent
		if err := rows.Scan(&agent.agentID, &agent.nodeName, &agent.certDER, &agent.certThumb); err != nil {
			return nil, nil, err
		}
		agents = append(agents, agent)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, nil, err
	}

	contexts := make([]service.NodeCompilationContext, 0)
	agentIDs := make(map[string]string)
	for _, agent := range agents {
		tags, err := GetLegacyCompilationTags(database, agent.agentID)
		if err != nil {
			return nil, nil, err
		}
		context := service.NodeCompilationContext{NodeName: agent.nodeName, Tags: tags}
		if certDER := validCurrentCertificateDER(agent.certDER, agent.certThumb); certDER != "" {
			context.CertificateDER = certDER
		}
		contexts = append(contexts, context)
		agentIDs[strings.ToLower(strings.TrimSpace(agent.nodeName))] = agent.agentID
	}
	return contexts, agentIDs, nil
}

// GetAgentCurrentCertificateDER renvoie le DER (base64) du certificat COURANT
// d'un agent, s'il est valide (empreinte cohérente). Sinon "" (le compilateur ne
// devra pas injecter de credential pour ce nœud). Utilisé par le déclencheur de
// compilation par nœud (compileNodeConfig).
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

// validCurrentCertificateDER renvoie le DER (base64) si, et seulement si, il
// correspond au certificat COURANT du nœud (son empreinte SHA-1 = celle stockée
// dans certificate_thumbprint). Après une rotation forcée, certificate_der reste
// l'ANCIEN certificat alors que certificate_thumbprint a été mis à jour : on
// retourne alors "" afin que le compilateur N'injecte PAS de credential (sinon
// le MOF serait chiffré avec une clé que le nœud ne détient plus).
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
	_ = logs.WriteLogFile(fmt.Sprintf("INFO [CONFIGURATION REPO] Node properties resolved; agent_id=%q count=%d tags=%v", agentID, resolvedProperties, compilationTags))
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
