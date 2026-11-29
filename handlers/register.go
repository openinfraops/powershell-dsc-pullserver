package handlers

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"go-dsc-pull/internal/auth"
	"go-dsc-pull/internal/db"
	"go-dsc-pull/internal/global"
	"go-dsc-pull/internal/logs"
	"go-dsc-pull/internal/schema"
	internalutils "go-dsc-pull/internal/utils"
	utils "go-dsc-pull/utils"
	"log"
	"net/http"
	"regexp"
	"strings"
)

// RegisterHandler gère l'enregistrement initial (POST /PSDSCPullServer.svc/Nodes)
func RegisterHandler(w http.ResponseWriter, r *http.Request) {
	// --- Contrôle de la signature Authorization DSC ---
	authHeader := r.Header.Get("Authorization")
	body, err := readBodyLimited(w, r, maxDSCRequestBody)
	if err != nil {
		return
	}
	// Charger la config pour récupérer la clé d'enregistrement
	registrationKeyPlain := global.AppConfig.DSCPullServer.RegistrationKey
	if registrationKeyPlain == "" {
		logs.WriteLogFile(fmt.Sprintf("[REGISTER][CONFIG] registrationKey missing in config file, server stopped."))
		http.Error(w, "Server configuration error: registrationKey missing", http.StatusInternalServerError)
		return
	}
	xmsDate := r.Header.Get("x-ms-date")
	valid, _ := internalutils.ValidateDSCRegistrationKey(body, xmsDate, authHeader, registrationKeyPlain)
	if !valid {
		log.Print("[REGISTER][AUTH] invalid DSC registration signature")
		http.Error(w, "Unauthorized: invalid signature", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req map[string]interface{}
	_ = json.Unmarshal(body, &req) // Body peut être vide en PUT
	// Extraire l'AgentId du segment d'URL si présent
	raw := r.PathValue("node")
	agentId := utils.ExtractAgentId(raw)
	if agentId == "" {
		agentId = generateAgentId()
	}

	// --- Insertion en base ---
	// Charger la config DB
	database := db.Shared()
	driver := global.AppConfig.Database.Driver
	// Défaut de persistance pour les NOUVEAUX nœuds (#87) : un nœud nouvellement
	// enregistré naît « persistant » lorsque dsc_settings.default_persistent est
	// vrai. Le ré-enregistrement ultérieur d'un nœud persistant est soumis à la
	// politique de ré-enregistrement (applyReregistrationPolicy).
	defaultPersistent := false
	var nameRegex *regexp.Regexp
	if settings, sErr := db.GetDscSettings(database); sErr == nil {
		defaultPersistent = settings.DefaultPersistent
		// Règle de nom « persistant » (#2) : une regex stockée dans
		// dsc_settings.persistent_name_regex marque persistant tout nœud dont le
		// nom matche. Ne fait que durcir. RE2 = temps linéaire, pas de ReDoS.
		if settings.PersistentNameRegex != nil && strings.TrimSpace(*settings.PersistentNameRegex) != "" {
			if re, rErr := regexp.Compile(strings.TrimSpace(*settings.PersistentNameRegex)); rErr == nil {
				nameRegex = re
			} else {
				logs.WriteLogFile(fmt.Sprintf("[REGISTER][CONFIG] invalid persistent_name_regex %q ignored: %v", *settings.PersistentNameRegex, rErr))
			}
		}
	}
	var existingAgentCount int
	_ = database.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ?`, agentId).Scan(&existingAgentCount)
	isNewNode := existingAgentCount == 0
	// Insertion ou mise à jour agent principal. On extrait les champs via
	// des assertions comma-ok (jamais de panic sur un payload malformé ou
	// un corps vide). Les champs manquants prennent la valeur zéro.
	agentInfo, _ := req["AgentInformation"].(map[string]interface{})
	nodeName, _ := agentInfo["NodeName"].(string)
	// Défaut de persistance EFFECTIF pour un nouveau nœud : persistant si le
	// réglage global default_persistent est vrai OU si son nom matche la règle
	// de nom « persistant » (#2). La règle ne fait que durcir (jamais démarquer).
	newNodePersistent := defaultPersistent
	if nameRegex != nil && nameRegex.MatchString(nodeName) {
		newNodePersistent = true
	}
	lcmVersion, _ := agentInfo["LCMVersion"].(string)
	regInfo, _ := req["RegistrationInformation"].(map[string]interface{})
	certInfo, _ := regInfo["CertificateInformation"].(map[string]interface{})
	registrationType, _ := regInfo["RegistrationMessageType"].(string)
	// Valeurs déclarées par le nœud dans le payload (CertificateInformation).
	// Elles servent de repli lorsqu'aucun certificat n'est présenté au TLS
	// (HTTP clair / validation client désactivée).
	declaredThumbprint, _ := certInfo["Thumbprint"].(string)
	// Normalise l'empreinte en minuscules : la base la compare sans LOWER()
	// (index-friendly) et la requête du middleware DSC s'appuie dessus.
	declaredThumbprint = strings.ToLower(declaredThumbprint)
	declaredSubject, _ := certInfo["Subject"].(string)
	declaredIssuer, _ := certInfo["Issuer"].(string)
	declaredNotBefore, _ := certInfo["NotBefore"].(string)
	declaredNotAfter, _ := certInfo["NotAfter"].(string)

	// Source de vérité : le certificat réellement présenté au TLS. On dérive
	// l'identité du certificat COURANT afin que certificate_thumbprint ==
	// sha1(certificate_der) == certificate_public_key (une seule source,
	// cohérente). On ne retombe sur les valeurs déclarées que si aucun
	// certificat n'a été présenté.
	thumbprint, subject, issuer, notbefore, notafter := declaredThumbprint, declaredSubject, declaredIssuer, declaredNotBefore, declaredNotAfter
	if ct, cs, ci, cnb, cna := clientCertInfo(r); ct != "" {
		thumbprint, subject, issuer, notbefore, notafter = ct, cs, ci, cnb, cna
	}

	// Clé publique du certificat client présenté au TLS (le certificat COURANT).
	// Stockée (nullable) pour un futur chiffrement de secret par nœud — non
	// consommée aujourd'hui.
	pubKey, keyAlgo := clientPublicKeyInfo(r)
	// Certificat complet (DER, base64) présenté au TLS : c'est le certificat
	// COURANT du nœud. Stocké (nullable) pour permettre à DSC de chiffrer les
	// credentials dans le MOF (CertificateFile). En revanche, pendant une
	// ROTATION de certificat, le certificat TLS présenté est l'ANCIEN, donc on
	// ne le stocke pas ici (voir certificate_rotation.go).
	certDER := clientCertificateDER(r)

	// Vérifie si NodeName existe avec un AgentId TEMP
	var tempAgentId string
	err = database.QueryRow(`SELECT agent_id FROM agents WHERE node_name = ? AND agent_id LIKE 'TEMP-%' AND deleted_at IS NULL`, nodeName).Scan(&tempAgentId)
	// Avant d'écraser l'identité (upsert / migration TEMP), on trace les
	// écrasements d'identité et les collisions de nom : ancienne/nouvelle
	// empreinte, IP, politique d'enregistrement, acteur. L'ancienne empreinte est
	// lue dans l'état pré-modification.
	ip := auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies)
	detectAndAuditIdentityChange(database, driver, agentId, nodeName, thumbprint, registrationType, ip, isNewNode, tempAgentId)

	// Politique de ré-enregistrement (#87) : le verdict est calculé AVANT
	// l'upsert pour lire l'ancienne empreinte dans son état pré-modification. Un
	// rejet stoppe l'enregistrement ; un passage en 'pending_reregistration'
	// bloque le service de la configuration tant qu'un admin n'a pas approuvé.
	//
	// Pour un nœud éphémère qui se ré-enregistre sous le même node_name avec un
	// nouvel agent_id (perte d'état LCM), la politique est appliquée à la ligne
	// éphémère existante (cible de la fusion) : voir mergeTargetID ci-dessous.
	dec := applyReregistrationPolicy(database, driver, agentId, nodeName, thumbprint, ip, isNewNode, tempAgentId)
	if dec.action == reregReject {
		logs.WriteLogFile(fmt.Sprintf("[REREGISTRATION] Rejected re-registration of node agent_id=%s node_name=%s (mode=%s)", agentId, nodeName, dec.mode))
		http.Error(w, "Forbidden: re-registration of this node is rejected by policy", http.StatusForbidden)
		return
	}

	// Cible de fusion d'identité éphémère. Un nœud non persistant qui perd son
	// état LCM se ré-enregistre sous le MÊME node_name avec un NOUVEL agent_id :
	// au lieu de créer un doublon, on fusionne la nouvelle identité dans la ligne
	// éphémère existante (même node_name, persistent=0). L'agent_id et l'empreinte
	// sont remplacés, les tags/configurations assignés sont conservés. Un nœud
	// PERSISTANT n'est jamais fusionné : il ne peut pas être converti en éphémère
	// par une requête d'enregistrement.
	mergeTargetID := ""
	if isNewNode && tempAgentId == "" && strings.TrimSpace(nodeName) != "" {
		_ = database.QueryRow(`SELECT agent_id FROM agents WHERE node_name = ? AND agent_id != ? AND agent_id NOT LIKE 'TEMP-%' AND deleted_at IS NULL AND persistent = 0 ORDER BY registered_at DESC`, nodeName, agentId).Scan(&mergeTargetID)
	}
	if mergeTargetID != "" {
		// La politique s'applique à la ligne éphémère existante, pas au nouvel
		// agent_id (qui est inconnu : verdict not_applicable).
		dec = applyReregistrationPolicy(database, driver, mergeTargetID, nodeName, thumbprint, ip, false, "")
		if dec.action == reregReject {
			logs.WriteLogFile(fmt.Sprintf("[REREGISTRATION] Rejected merged re-registration of ephemeral node agent_id=%s node_name=%s (mode=%s)", mergeTargetID, nodeName, dec.mode))
			http.Error(w, "Forbidden: re-registration of this node is rejected by policy", http.StatusForbidden)
			return
		}
	}

	// agentOK indique si la ligne de l'agent existe réellement en base après
	// l'étape d'upsert/migration/fusion. On n'assigne de configuration
	// (agent_configurations) que si l'agent existe, sinon l'INSERT violerait la
	// FOREIGN KEY (constaté en production : "Failed to assign node
	// configuration" sur MSSQL, agent_id orphelin).
	agentOK := false
	if err == nil && tempAgentId != "" {
		// Migration TEMP → réel.
		// SQL Server interdit de modifier la PK agents.agent_id lorsqu'une table
		// enfant (agent_tags, agent_configurations, agent_ips) la référence via une
		// FOREIGN KEY : un `UPDATE agents SET agent_id = ...` échoue avec une erreur
		// de contrainte (constaté en production sur MSSQL). On insère donc une
		// nouvelle ligne avec l'ID réel, on ré-attache les lignes enfants, puis on
		// supprime la ligne TEMP, le tout dans une transaction.
		if migrateErr := replaceAgentIdentity(database, driver, tempAgentId, agentId, nodeName, lcmVersion, registrationType, thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo, newNodePersistent); migrateErr != nil {
			logs.WriteLogFile(fmt.Sprintf("[ERROR][REGISTER][DB] Migration of TEMP agent %s to %s failed: %v", tempAgentId, agentId, migrateErr))
		} else {
			agentOK = true
		}
	} else if mergeTargetID != "" {
		// Fusion d'identité éphémère : remplace l'ancienne identité (agent_id +
		// empreinte) par la nouvelle en conservant tags/configs/ips/properties.
		mergeErr := replaceAgentIdentity(database, driver, mergeTargetID, agentId, nodeName, lcmVersion, registrationType, thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo, false)
		if mergeErr != nil {
			logs.WriteLogFile(fmt.Sprintf("[ERROR][REGISTER][DB] Identity merge of ephemeral agent %s to %s failed: %v", mergeTargetID, agentId, mergeErr))
		} else {
			agentOK = true
			// Audit explicite de la fusion d'identité.
			auditAgentIdentityMerge(database, driver, mergeTargetID, agentId, nodeName, thumbprint, ip)
			if dec.action == reregPending {
				// Mode approval (#87) appliqué à la cible éphémère.
				if stateErr := db.SetAgentState(database, driver, agentId, "pending_reregistration"); stateErr != nil {
					logs.WriteLogFile(fmt.Sprintf("[ERROR][REGISTER][DB] Error setting pending_reregistration state: %v", stateErr))
				} else {
					logs.WriteLogFile(fmt.Sprintf("[REREGISTRATION] Ephemeral node agent_id=%s set to pending_reregistration (mode=approval)", agentId))
				}
			}
		}
	} else {
		// Upsert de la ligne principale de l'agent (enrôlement ou
		// ré-enregistrement / renouvellement de certificat).
		err = upsertAgent(database, driver, agentId, nodeName, lcmVersion, registrationType, thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo, isNewNode, newNodePersistent)
		if err != nil {
			logs.WriteLogFile(fmt.Sprintf("[ERROR][REGISTER][DB] Error upserting agent: %v", err))
		} else {
			agentOK = true
			if dec.action == reregPending {
				// Mode approval (#87) : le nœud persistant ré-enregistré passe en
				// attente d'approbation. La configuration n'est plus servie tant
				// qu'un admin n'a pas validé le ré-enregistrement.
				if stateErr := db.SetAgentState(database, driver, agentId, "pending_reregistration"); stateErr != nil {
					logs.WriteLogFile(fmt.Sprintf("[ERROR][REGISTER][DB] Error setting pending_reregistration state: %v", stateErr))
				} else {
					logs.WriteLogFile(fmt.Sprintf("[REREGISTRATION] Persistent node agent_id=%s set to pending_reregistration (mode=approval)", agentId))
				}
			}
		}
	}

	// Stoque le certificat complet (DER) du nœud, de manière ADDITIVE et
	// séparée de l'upsert : la ligne vient d'être créée/migrée/fusionnée (agentOK
	// == true). On ne modifie pas les requêtes INSERT/UPDATE existantes afin de
	// ne rien casser (enregistrement, fusion, migration TEMP). Le DER ne doit
	// être stocké QUE lorsque le certificat présenté au TLS est le certificat
	// courant (c'est le cas ici). La rotation forcée, elle, ne fournit pas le
	// nouveau DER (voir certificate_rotation.go).
	if agentOK && certDER != "" {
		if _, derErr := database.Exec(`UPDATE agents SET certificate_der = ? WHERE agent_id = ?`, certDER, agentId); derErr != nil {
			logs.WriteLogFile(fmt.Sprintf("[ERROR][REGISTER][DB] Error storing agent certificate DER: %v (agentId=%s)", derErr, agentId))
		}
	}

	// Only replace config links when registration payload actually contains ConfigurationNames.
	extractedConfigNames := []string{}
	if agentOK {
		if configNames, ok := req["ConfigurationNames"]; ok {
			switch vv := configNames.(type) {
			case []interface{}:
				for _, n := range vv {
					if s, ok := n.(string); ok && s != "" {
						extractedConfigNames = append(extractedConfigNames, s)
					}
				}
			case string:
				if vv != "" {
					extractedConfigNames = append(extractedConfigNames, vv)
				}
			}
		}

		if len(extractedConfigNames) == 0 {
			logs.WriteLogFile(fmt.Sprintf("[INFO][REGISTER][DB] No ConfigurationNames provided, keeping existing links for agentId=%s", agentId))
		} else {
			_, err := database.Exec(`DELETE FROM agent_configurations WHERE agent_id = ?`, agentId)
			if err != nil {
				logs.WriteLogFile(fmt.Sprintf("[ERROR][REGISTER][DB] Error deleting existing configurations: %v", err))
			}
			for _, configName := range extractedConfigNames {
				if driver == "sqlite" {
					logs.WriteLogFile(fmt.Sprintf("[INFO][REGISTER][DB] Inserting config (SQLite): agentId=%s, config=%s", agentId, configName))
					_, err := database.Exec(`INSERT OR REPLACE INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, agentId, configName)
					if err != nil {
						logs.WriteLogFile(fmt.Sprintf("[ERROR][REGISTER][DB] Error inserting config: %v (agentId=%s, config=%s)", err, agentId, configName))
					}
				} else {
					logs.WriteLogFile(fmt.Sprintf("[INFO][REGISTER][DB] Inserting config (MSSQL): agentId=%s, config=%s", agentId, configName))
					_, err := database.Exec(`IF NOT EXISTS (SELECT 1 FROM agent_configurations WHERE agent_id = ? AND configuration_name = ?) INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, agentId, configName, agentId, configName)
					if err != nil {
						logs.WriteLogFile(fmt.Sprintf("[ERROR][REGISTER][DB] Error inserting config: %v (agentId=%s, config=%s)", err, agentId, configName))
					}
				}
			}
		}
	}
	if agentOK && isNewNode && mergeTargetID == "" && len(extractedConfigNames) == 0 {
		if driver == "sqlite" {
			_, err = database.Exec(`INSERT OR REPLACE INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, agentId, nodeName)
		} else {
			_, err = database.Exec(`IF NOT EXISTS (SELECT 1 FROM agent_configurations WHERE agent_id = ? AND configuration_name = ?) INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, agentId, nodeName, agentId, nodeName)
		}
		if err != nil {
			logs.WriteLogFile(fmt.Sprintf("[ERROR][REGISTER][CONFIG] Failed to assign node configuration %s: %v", nodeName, err))
		}
	}
	if agentOK && isNewNode && tempAgentId == "" {
		triggerNodeRecompileAsync(agentId, nodeName)
	}

	resp := schema.RegisterResponse{AgentId: agentId}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("ProtocolVersion", "2.0")
	_ = json.NewEncoder(w).Encode(resp)
}

// upsertAgent insère ou met à jour la ligne principale d'un agent selon qu'il
// s'agit d'un nouvel enregistrement (enrôlement) ou d'un ré-enregistrement
// (ex. renouvellement du certificat du nœud).
//
//   - Nouvel agent : insertion, avec state='pending_apply'.
//   - Agent déjà enregistré : mise à jour des champs du nœud et du certificat
//     (thumbprint, subject, issuer, notbefore, notafter) SANS écraser
//     registered_at, last_communication, has_error_last_report, needs_recompile,
//     state ni deleted_at. C'est ce qui permet le renouvellement de certificat.
func upsertAgent(database *sql.DB, driver, agentId, nodeName, lcmVersion, registrationType, thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo string, isNewNode, persistent bool) error {
	if isNewNode {
		// Un nouveau nœud naît « persistant » selon le réglage global
		// dsc_settings.default_persistent et/ou la règle de nom « persistant »
		// (#2/#87). Le ré-enregistrement suivant d'un nœud persistant sera soumis
		// à la politique de ré-enregistrement.
		persistentVal := 0
		if persistent {
			persistentVal = 1
		}
		if driver == "sqlite" {
			_, err := database.Exec(`INSERT OR REPLACE INTO agents (agent_id, node_name, lcm_version, registration_type, certificate_thumbprint, certificate_subject, certificate_issuer, certificate_notbefore, certificate_notafter, certificate_public_key, certificate_key_algorithm, persistent, state) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				agentId, nodeName, lcmVersion, registrationType, thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo, persistentVal, "pending_apply")
			return err
		}
		_, err := database.Exec(`IF NOT EXISTS (SELECT 1 FROM agents WHERE agent_id = ?) INSERT INTO agents (agent_id, node_name, lcm_version, registration_type, certificate_thumbprint, certificate_subject, certificate_issuer, certificate_notbefore, certificate_notafter, certificate_public_key, certificate_key_algorithm, persistent, registered_at, last_communication, state, has_error_last_report) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, GETUTCDATE(), GETUTCDATE(), 'pending_apply', 0)`,
			agentId, agentId, nodeName, lcmVersion, registrationType, thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo, persistentVal)
		return err
	}
	// Ré-enregistrement : mise à jour (le renouvellement de certificat aboutit ici).
	// On lève aussi force_cert_rotation=0 : le nœud a présenté un nouveau
	// certificat (le renouvellement « ASAP » demandé par un admin est satisfait).
	_, err := database.Exec(`UPDATE agents SET node_name=?, lcm_version=?, registration_type=?, certificate_thumbprint=?, certificate_subject=?, certificate_issuer=?, certificate_notbefore=?, certificate_notafter=?, certificate_public_key=COALESCE(NULLIF(?, ''), certificate_public_key), certificate_key_algorithm=COALESCE(NULLIF(?, ''), certificate_key_algorithm), force_cert_rotation=0 WHERE agent_id=?`,
		nodeName, lcmVersion, registrationType, thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo, agentId)
	return err
}

// replaceAgentIdentity remplace l'identité d'un agent existant (oldAgentID) par
// une nouvelle identité (newAgentID) après un enregistrement authentifié. MSSQL
// refuse de modifier la PK agents.agent_id référencée par les tables enfants,
// d'où l'insertion d'une nouvelle ligne puis la ré-attribution des enfants
// (agent_tags, agent_configurations, agent_ips, node_properties) et la
// suppression de l'ancienne ligne, le tout dans une transaction.
//
// Deux usages :
//   - Migration TEMP-* → ID réel (pré-inscription qui s'enregistre).
//   - Fusion d'identité éphémère : un nœud non persistant qui perd son état LCM
//     et se ré-enregistre sous le même node_name avec un nouvel agent_id. La
//     nouvelle identité remplace l'ancienne (agent_id + empreinte) tandis que
//     les tags / configurations assignés sont conservés.
//
// `persistent` est la valeur à appliquer à la nouvelle ligne : pour une
// migration TEMP c'est le défaut calculé (newNodePersistent), pour une fusion
// éphémère c'est false (on conserve le caractère non persistant du nœud).
func replaceAgentIdentity(database *sql.DB, driver, oldAgentID, newAgentID, nodeName, lcmVersion, registrationType, thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo string, persistent bool) error {
	tx, err := database.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// La nouvelle ligne porte la persistance demandée : pour une migration TEMP
	// c'est le défaut calculé (newNodePersistent) ; pour une fusion éphémère c'est
	// false, afin de conserver le caractère non persistant du nœud (#2/#87).
	persistentVal := 0
	if persistent {
		persistentVal = 1
	}
	if driver == "sqlite" {
		_, err = tx.Exec(`INSERT OR REPLACE INTO agents (agent_id, node_name, lcm_version, registration_type, certificate_thumbprint, certificate_subject, certificate_issuer, certificate_notbefore, certificate_notafter, certificate_public_key, certificate_key_algorithm, persistent, state) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			newAgentID, nodeName, lcmVersion, registrationType, thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo, persistentVal, "pending_apply")
	} else {
		_, err = tx.Exec(`IF NOT EXISTS (SELECT 1 FROM agents WHERE agent_id = ?) INSERT INTO agents (agent_id, node_name, lcm_version, registration_type, certificate_thumbprint, certificate_subject, certificate_issuer, certificate_notbefore, certificate_notafter, certificate_public_key, certificate_key_algorithm, persistent, registered_at, last_communication, state, has_error_last_report) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, GETUTCDATE(), GETUTCDATE(), 'pending_apply', 0)`,
			newAgentID, newAgentID, nodeName, lcmVersion, registrationType, thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo, persistentVal)
	}
	if err != nil {
		return fmt.Errorf("insert new agent %s: %w", newAgentID, err)
	}

	for _, q := range []string{
		`UPDATE agent_tags SET agent_id = ? WHERE agent_id = ?`,
		`UPDATE agent_configurations SET agent_id = ? WHERE agent_id = ?`,
		`UPDATE agent_ips SET agent_id = ? WHERE agent_id = ?`,
		`UPDATE node_properties SET node_id = ? WHERE node_id = ?`,
	} {
		if _, err := tx.Exec(q, newAgentID, oldAgentID); err != nil {
			return fmt.Errorf("reattach children from %s to %s: %w", oldAgentID, newAgentID, err)
		}
	}

	if _, err := tx.Exec(`DELETE FROM agents WHERE agent_id = ?`, oldAgentID); err != nil {
		return fmt.Errorf("delete replaced agent %s: %w", oldAgentID, err)
	}
	return tx.Commit()
}

func generateAgentId() string {
	return randomHex(8) + "-" + randomHex(4) + "-" + randomHex(4) + "-" + randomHex(4) + "-" + randomHex(12)
}

// randomHex génère n caractères hexadécimaux via crypto/rand (source
// cryptographiquement sûre, contrairement à math/rand qui était déprécié).
func randomHex(n int) string {
	const letters = "0123456789ABCDEF"
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand ne doit pratiquement jamais échouer. En cas de pépin on
		// retombe sur un motif déterministe pour ne pas bloquer l'enregistrement
		// (l'agent_id n'est pas secret).
		for i := range b {
			b[i] = byte(i*7 + 3)
		}
	}
	for i := range b {
		b[i] = letters[b[i]&0x0F]
	}
	return string(b)
}
