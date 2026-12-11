# Rulesets (GitHub API payloads)

GitHub n'importe **pas** automatiquement ces fichiers depuis le dépôt : ils
décrivent des rulesets de dépôt (`openinfraops/powershell-dsc-pullserver`) à
créer via l'API REST. Ils sont versionnés ici pour documenter et reproduire la
configuration.

## `release_tags.json` — tags de release `v*`

- `target: tag`, `conditions.ref_name.include: ["v*"]`.
- Règles : **`deletion`** (interdit de supprimer un tag `v*`) +
  **`non_fast_forward`** (interdit de réécrire/forcer un tag `v*`).
- `enforcement: active`.

Appliqué :
- Empêche qu'un tag de release existant soit supprimé ou réécrit (force push).
- La création reste permise au propriétaire (seul à avoir accès en écriture).

## `main_branch.json` — branche `main` (référence)

Règles :
- **`deletion`** + **`non_fast_forward`** : pas de suppression ni force push.
- **`pull_request`** : tout passe par une PR (pas de push direct).
- **`required_status_checks`** : exige le job CI `Build, vet, test, security`
  (qui contient le step `Check version marker consistency`).

> Note : si tu as déjà configuré le ruleset `default` dans l'UI, ce fichier sert
> de **référence** pour aligner la config ; ne le ré-applique pas via l'API avec
> le même nom sans vérifier la configuration existante (risque d'écrasement).

## Bypass actors

Les deux `bypass_actors` sont volontairement vides. Pour que tes deux comptes
(`cmangeney`, `gerardlemetayerc`) puissent créer/pousser les tags et gérer les
déploiements sans être bloqués, ajoute-les via l'API ou l'UI avec
`bypass_mode: always` (ou `repository_role: admin`).

## Création via l'API

```bash
# Repository ruleset (branch main)
curl -X POST \
  -H "Authorization: Bearer $GITHUB_TOKEN" \
  -H "Accept: application/vnd.github+json" \
  https://api.github.com/repos/openinfraops/powershell-dsc-pullserver/rulesets \
  -d @rulesets/main_branch.json

# Tags v* — remplacer "branch" par "tag" dans le contenu (déjà fait pour release_tags.json)
curl -X POST \
  -H "Authorization: Bearer $GITHUB_TOKEN" \
  -H "Accept: application/vnd.github+json" \
  https://api.github.com/repos/openinfraops/powershell-dsc-pullserver/rulesets \
  -d @rulesets/release_tags.json
```

Référence : `POST /repos/{owner}/{repo}/rulesets`
(https://docs.github.com/en/rest/rules/rules#create-a-repository-ruleset)
