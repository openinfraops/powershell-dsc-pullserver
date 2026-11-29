# DSC Configuration Repository

This directory is a starter repository layout. In production, put these files in a dedicated Git repository and point the pull server configuration at its clone URL and branch.

## Layout

- Le compilateur détecte aussi le layout historique `configs/definitions` + `configs/configurations`. Il charge alors les PSD1 sous `definitions/os`, `environnement`, `hostgroup`, `application` et `node`, puis fusionne dans cet ordre : OS, environnement, hostgroups, application, composant, nœud. Les entrées ayant la même clé `function::resource` et le même `Name` sont remplacées par la couche suivante.
- `configurations/*.psd1` declares a layer for a configuration family: `ConfigurationName`, `Priority`, optional `Match` tag selectors, module, optional `RequiredModules`, function name, and parameter data.
- `modules/*.psm1` contains the DSC `Configuration` functions.
- `scripts/Compile-Configurations.ps1` selects matching layers, sorts by ascending `Priority` then `Name`, merges parameter data recursively, and writes one canonical MOF per configuration family.

Layers for a family must use the same PowerShell module and `Configuration` function. Later layers override scalar values and entries with the same `Name` in arrays. Resource data is grouped under keys formatted as `function::DscResource`, for example `default::WindowsFeature`; the function prefix dispatches to a PowerShell function in the module, and the resource suffix describes the DSC resource type that function declares. Use the `Match` keys `OS`, `Environnement`, `Hostgroup`, `Application`, `Composant`, and `NodeName` to align selectors with node tags. An omitted or empty `Match` applies as a base layer. Assign the `ConfigurationName` to agents.

## Requirements

Run the pull server on Windows with PowerShell 7 (`pwsh`) installed. Git transport and checkout are implemented in Go with `go-git`; a separate `git.exe` installation is not required. The service account needs network access to the repository and write access to the configured checkout directory. DSC resources referenced by a configuration must be available to that same PowerShell installation. Declare them in each manifest's `RequiredModules`; the compiler imports those modules before importing the PSM1. The example uses `RequiredModules = @('cChoco')`, which must be installed on the server before compiling its Sources and Packages groups.

The compiler script is executable code from the configured repository. Only use a trusted repository and protect its write permissions. Public HTTPS and local repositories need no extra credentials. For private repositories, `go-git` needs an explicitly configured authentication method; it does not automatically use Git Credential Manager or the Windows SSH agent. Do not embed credentials in the repository.

## Scheduler administration

Configure the repository URL, branch, checkout path, compiler script, PowerShell executable, synchronization interval, and optional compile-on-registration behavior from the admin Scheduler page. These values are persisted in the `configuration_repo_settings` database table. Relative checkout paths resolve from the server executable directory. The sync task runs asynchronously at startup and then at the configured interval. Administrators can also run it from the Scheduler page or `POST /api/v1/scheduler/configuration-repo/run`.

When compile-on-registration is enabled, a new agent compiles its assigned configuration names using a temporary JSON context containing the node name, assigned configuration names, and server-side tags. The compiler selects matching layers and overrides the merged `NodeName` parameter with the registering node's name. If no configuration is assigned, the node name is used as the configuration name. Existing agents that re-register do not trigger this behavior.

For the historical layout, the node tags must include `OS`, `Environnement`, `Application`, `Composant`, and `Hostgroup` (one or more values); aliases such as `OperatingSystem`, `Environment`, and `Component` are accepted. Hostgroups may also be supplied as a comma- or semicolon-separated value. This console stores generic tags and does not infer these values from the legacy infrastructure database, so populate the tags before compiling. The scheduler refresh compiles one node-specific MOF for each registered node and associates the MOF name with its agent; DSC checks the generated MOF checksum on its next poll.

## Secrets (`[Encrypted]`)

Secrets ne doivent jamais être stockés en clair dans un PSD1 versionné en git. Utilisez le format `[Encrypted]<blob CMS>`, analogue au chiffrement Puppet/Hiera : la valeur est chiffrée avec le certificat **public**, seuls les détenteurs du certificat **privé** (le serveur pull) peuvent la déchiffrer.

### Générer la clé

Sur le serveur pull, lancez :

```
dsc-pullserver.exe init-secret-key
```

Cela crée un certificat X.509 auto-signé `CN=dsc-secret-encryption`, l'installe dans `Cert:\LocalMachine\My` (avec sa clé privée) et exporte le certificat public en `.cer`. Le terminal affiche le thumbprint (SHA1) à reporter dans `config.json` :

```json
"dsc_pullserver": {
  "secret_certificate_file": "dsc-secret-encryption.cer",
  "secret_certificate_thumbprint": "AABBCCDDEEFF00112233445566778899AABBCCDD"
}
```

Le fichier `.cer` (certificat public) peut être partagé/copié ; il ne permet que de chiffrer. La clé privée reste dans le magasin du serveur. **Régénérer la clé invalide les `[Encrypted]` déjà produits** : il faut alors les re-chiffrer avec le nouveau certificat.

### Chiffrer une valeur

Le module `DSCPullServer` fournit le helper `Convert-DSCPassword` :

```powershell
Convert-DSCPassword -Value 'P@ssw0rd!' -PublicKeyPath .\dsc-secret-encryption.cer
# -> '[Encrypted]-----BEGIN CMS-----MIIBnw...-----END CMS-----'  (une seule ligne)
```

Collez la sortie comme **valeur** d'un paramètre dans le PSD1 (versionné en git) :

```powershell
Parameters = @{
    # ...
    'default::MyResource' = @(
        @{ Name = 'MyResource'; PSDscAllowPlainTextPassword = $false; Password = '[Encrypted]<MIAG...>' }
    )
}
```

### Déchiffrement à la compilation (secret opérateur, couche 1)

`Compile-Configurations.ps1` reçoit `-PublicKeyPath <chemin .cer>` (argument visible) et lit l'empreinte via la variable d'environnement `DSC_SECRET_CERT_THUMBPRINT`. Le serveur fournit automatiquement ces deux éléments depuis les réglages de `config.json`. Lorsqu'un paramètre commence par `[Encrypted]`, le compilateur le déchiffre (`Unprotect-CmsMessage`) avec le certificat privé de l'opérateur (`dsc-secret-encryption`) et le convertit en `[SecureString]`. Les valeurs non préfixées par `[Encrypted]` sont laissées telles quelles. Si une valeur `[Encrypted]` est rencontrée sans certificat de déchiffrement disponible, la compilation échoue volontairement.

### Chiffrement du credential dans le MOF (certificat du nœud, couche 2)

Une fois le secret déchiffré, `Compile-Configurations.ps1` passe le **certificat du nœud** (clé publique, au format `CertificateFile`) dans le `ConfigurationData` DSC via le paramètre `-ConfigurationData` :

```powershell
-ConfigurationData @{ AllNodes = @(@{ NodeName = $nodeName; CertificateFile = <chemin .cer> }) }
```

DSC utilise alors ce certificat pour chiffrer chaque `[PSCredential]`/`[SecureString]` dans le **MOF** (enveloppe CMS). Le nœud, détenteur de la **clé privée** correspondante, peut le déchiffrer à l'application.

**Source du certificat : stocké en base, pas un chemin de fichier.** Le serveur conserve le **DER** du certificat de nœud (base64) dans `agents.certificate_der`, récupéré au moment de l'enregistrement mTLS. Le compilateur reçoit ce DER dans le contexte du nœud (`certificate_der`), l'écrit dans un `.cer` temporaire et s'en sert comme `CertificateFile`. Aucun chemin n'est fourni par l'appelant ; le `.cer` temporaire est supprimé en fin de compilation (les valeurs de clé publique restent en base, seul le chemin est interne au compilateur).

**Exigences du certificat pour le chiffrement.** DSC ne chiffre un `[PSCredential]` dans le MOF qu'avec un certificat **RSA** (`1.2.840.113549.1.1.1`) portant l'EKU « Chiffrement des documents » (`1.3.6.1.4.1.311.80.1`) **et** dont l'attribut **Utilisation de la clé** (KeyUsage, OID `2.5.29.15`) contient **`Chiffrement des données` (DataEncipherment) OU `Chiffrement de la clé` (KeyEncipherment)**. Un certificat avec uniquement `DigitalSignature` (0x80) — même RSA + EKU corrects — **fait échouer** la compilation DSC (« Impossible d'utiliser le certificat … pour le chiffrement »). `New-SelfSignedCertificate` applique par défaut `KeyEncipherment, DigitalSignature` (0xa0), ce qui convient.

Si le certificat du nœud n'est pas utilisable (non-RSA, sans EKU, KeyUsage sans chiffrement, ou absent), `Test-CertificateForDSCEncryption` retourne `$false` et le compilateur **retire les credentials** de la configuration : le MOF est alors compilé en **accès anonyme** (aucun échec), conformément au choix « ignorer le credential ».

**Rotation du certificat.** `certificate_der` est rafraîchi à l'**enregistrement** (re-registration) du nœud, puis **resynchronisé** dès que le nœud se présente ensuite au serveur avec son certificat courant (contrôle de liaison cert↔nœud). Lors d'une **rotation forcée** (`CertificateRotation`), le certificat présenté au TLS est l'**ancien** (le nouveau n'arrive que sous forme de SPKI dans le corps), donc `certificate_der` reste brièvement l'ancien. Le serveur compare alors `sha1(certificate_der)` à `certificate_thumbprint` : en cas de divergence, le compilateur **ignore le credential** (avec un avertissement) jusqu'au prochain contact du nœud présentant le nouveau certificat — pour ne pas chiffrer le MOF avec une clé que le nœud ne détient plus.
