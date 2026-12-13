# Séquences / exemples (§3 & §4)

Le spec documente des **séquences** pour chaque opération — la suite ordonnée des
échanges entre le client (LCM) et le serveur. Dans la source (DOCX), ces exemples
sont rendus sous forme de motifs de séquence (lignes/messages) ; voici leur analyse
sous forme d'étapes logiques.

> ⚠️ Les séquences sont des **motifs d'échange** (la sortie texte du DOCX ne
> restitue pas le dessin). Ce fichier synthétise le déroulé attendu ; pour le
> **câblage exact des messages** (URI, en-têtes, corps, statuts) se reporter au
> fichier d'opération correspondant.

---

## Séquence : RegisterDscAgent (§3.9)

1. Le client LCM construit son **AgentId** (UUID) et son certificat.
2. `PUT /PSDSCPullServer.svc/Nodes(AgentId='<agentId>')` avec `Content-Type:
   application/json` et `Authorization: Shared <hmac>`.
3. Le serveur **vérifie** l'autorisation (HMAC du corps, §2.2.2.7), **enregistre** le
   nœud (AgentId → certificat + métadonnées) et répond `200 OK`.
4. Le client est prêt à effectuer les pulls suivants.

## Séquence : GetDscAction (§3.8)

1. `POST /PSDSCPullServer.svc/Nodes(AgentId='<agentId>')/GetDscAction` avec
   `Content-Type: application/json`.
2. Corps `ActionRequest` (optionnel `ClientStatus`).
3. Le serveur répond `ActionContent` (`NodeStatus` = `GetConfiguration`/
   `UpdateMetaConfiguration`/`Retry`/`OK`, avec `Details[]`).
4. Selon le `NodeStatus`, le client télécharge la config ou met à jour la
   méta-configuration.

## Séquence : GetConfiguration (§3.6 / §3.1)

1. `GET /PSDSCPullServer.svc/Nodes(AgentId='<agentId>')/Configurations(ConfigurationName='<config>')/ConfigurationContent`
   (`application/octet-stream`).
2. Le serveur vérifie le `AgentId` + `ConfigurationName` (insensible à la casse).
3. Réponse `200` avec `Checksum` + `ChecksumAlgorithm` + `ProtocolVersion: 2.0`, et
   le **corps BLOB** (MOF).
4. Le client applique la configuration.

## Séquence : GetModule (§3.7 / §3.2)

1. `GET /PSDSCPullServer.svc/Modules(ModuleName='<module>',ModuleVersion='<version>')/ModuleContent`
   (`application/octet-stream`).
2. Le serveur fait correspondre `ModuleName`/`ModuleVersion` (insensible à la casse).
3. Réponse `200` avec `Checksum` + `ChecksumAlgorithm` + `AgentId` +
   `ProtocolVersion: 2.0`, et le **corps BLOB** du module.

## Séquence : SendReport (§3.10)

1. `POST /PSDSCPullServer.svc/Nodes(AgentId='<agentId>')/SendReport` avec
   `Content-Type: application/json`.
2. Corps `ReportRequest` (avec `JobId` obligatoire).
3. Le serveur stocke le rapport (restitution par `GetReports`) et répond `200 OK`.

## Séquence : GetReports (§3.11)

1. `GET /PSDSCPullServer.svc/Nodes(AgentId='<agentId>')/Reports(JobId='<jobId>')`.
2. Le serveur renvoie le **rapport stocké brut** (`ReportContent` BLOB).

## Séquence : SendStatusReport / GetStatusReport (§3.4 / §3.5, v1.x)

Variantes **legacy**, remplacées par `SendReport`/`GetReports` en v2.0. Non
implémentées par `go-dsc-pull`.

---

## Remarque sur la négociation de version

Comme il n'y a **pas** de négociation de capacité (§1.7 = `None`), la séquence ne
comporte pas d'échange de version : le client annonce `ProtocolVersion: 2.0` et le
serveur répond en v2.0.
