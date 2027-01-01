# Qualifier un test de régression entre des révisions Git

La commande `check` vérifie qu’un ou plusieurs tests de régression commité(s) (`node:test`, `bun:test`, `vitest`, `cargo-test`) détectent une correction précise. Elle exécute le même test sur trois projections déclarées : la révision corrigée (`fixed`), la révision qui contient le bug (`known-bug`) et une révision neutre (`neutral`).

## Boucle quotidienne sans plomberie (`--changed`, `--base`, `--neutral auto`, `--mode`)

Pour qualifier rapidement les changements de la branche courante sans manipuler de SHA à la main :

```sh
assertledger check --changed --dry-run
assertledger check --changed --mode dev --allow-unsafe-execution
assertledger check --changed --allow-unsafe-execution
```

- `--changed` résout automatiquement :
  - la base (`--base auto` si `--before` et `--base` sont omis) : `@{upstream}` s’il est configuré et divergeant de `HEAD`, sinon le `git merge-base` le plus proche parmi `origin/main`, `origin/master`, `origin/develop`, `main`, `master`, `develop` (repli sur `HEAD~1` si `HEAD` est égal à la branche détectée) ;
  - la révision corrigée (`HEAD` par défaut, surchargeable via `--after`) ;
  - un ou plusieurs fichiers de test de régression modifiés dans `before..after` (refus `MISSING_TEST` si aucun fichier de test n’a changé ; hors `--changed`, plusieurs fichiers modifiés restent refusés par `GIT_REGRESSION_TEST_AMBIGUOUS`) ;
  - le contrôle neutre (`--neutral auto` si `--neutral` est omis).
- `--base <REF|auto>` permet aussi de choisir une base explicite (résolue via `git merge-base`) sans `--changed`. Combiner `--before` et `--base` est refusé (`GIT_BASE_BEFORE_CONFLICT`, code de sortie 4).
- `--neutral auto` inspecte jusqu’à 50 ancêtres premier-parent de `before` (`git rev-list --first-parent -n 50 <before>~1`) et sélectionne le plus récent `N` dont le diff `N..before` est non vide, sans aucun chevauchement de chemins avec `before..after` (ni dans `N~1..N`), ne touche aucun fichier build/manifeste/lockfile (`package.json`, `Cargo.toml`, `Cargo.lock`, `pyproject.toml`, `pnpm-lock.yaml`, `bun.lock`, `package-lock.json`, `yarn.lock`), et reste représentable en UTF-8 sans lien symbolique, sous-module ni binaire. Ses changements disjoints sont projetés sur `after` afin de préserver le correctif tout en testant une perturbation historique réelle ; s’il n’existe aucun ancêtre disjoint qualifié, `check` échoue en fail-closed avec `GIT_NEUTRAL_AUTO_NOT_FOUND` (code de sortie 4).
- `--mode <release|dev>` contrôle le nombre de tentatives requises :
  - `release` (par défaut) : `policy.requiredAttempts = 2`, scellé pour la publication et accepté par `assertledger hook git --strict` ;
  - `dev` : `policy.requiredAttempts = 1`, plus rapide en boucle locale, explicitement étiqueté `[DEV / 1 attempt — not release-sealed]` dans `--brief`, `status`, `check --dry-run` et `summary.md`. `assertledger hook git --strict` refuse tout manifeste avec `requiredAttempts < 2` (`DEV_PROOF_NOT_RELEASE_SEALED`), tandis que les hooks `Stop` des assistants restent consultatifs afin de ne pas bloquer l’édition en cours de tour.

## Invocation explicite

Remplacez `BEFORE`, `AFTER` et `NEUTRAL` par vos révisions. Cette commande s’utilise sur une ligne
sous PowerShell comme dans un shell POSIX :

```sh
assertledger check . --before BEFORE --after AFTER --neutral NEUTRAL --neutral-reason "raison explicite du contrôle" --test tests/regression.test.js --base-test tests/base.test.js --out .assertledger/evidence --allow-unsafe-execution
```

`--after` utilise `HEAD` par défaut. `--base-test` peut être répété. Le dossier donné à `--out` doit être un nouveau chemin relatif au dépôt. AssertLedger le réserve de manière exclusive, écrit `executed-request.json` et `summary.md`, puis publie `manifest.json` en dernier par renommage atomique. La présence de `manifest.json` est le marqueur de complétion ; un lecteur doit ignorer un dossier qui ne le contient pas.

## GitHub Actions (`action.yml`)

Sur événement `pull_request`, `command: check` sélectionne `neutral: "auto"` par défaut si `neutral` est omis, et accepte `mode: "release"` (défaut) ou `mode: "dev"`. La garde de sécurité refusant `comment-on-pr: "true"` conjointement avec `allow-unsafe-execution: "true"` reste strictement appliquée.

Le mode d’exécution est toujours choisi explicitement. Sans `--container-image` ni `--allow-unsafe-execution`, `check` refuse de s’exécuter ; les deux ensemble sont refusés avec `ISOLATION_MODE_CONFLICT`.

Pour isoler l’exécution, remplacez `--allow-unsafe-execution` par `--container-image NOM@sha256:DIGEST`. Chaque contrôle et chaque candidat s’exécute alors dans un conteneur Linux neuf, sans réseau ni montage de l’hôte, avec les limites par défaut et un délai de 30 secondes par exécution. L’image doit déjà être présente sur le démon et contenir `node` : AssertLedger ne la télécharge jamais. `--container-runtime` accepte la commande du runtime sous forme de tableau JSON, `["docker"]` par défaut. Le manifeste produit est alors en version `2.0.0`. Voir [l’isolation par conteneur](container-isolation.md).

L’exécution `trusted-local` est volontairement **UNSANDBOXED**. Le drapeau `--allow-unsafe-execution` constitue l’autorisation distincte de l’opérateur. Côté SDK, `new AssertLedger().checkGitRegression(options)` exige `allowUnsafeExecution: true` et renvoie un manifeste v1 ; `checkGitRegressionV2(options)` exige `container: { image }` et renvoie un manifeste v2.

MCP expose le parcours `trusted-local` avec `assertledger_check` (alias `testforge_check`) seulement si
l’opérateur a démarré le serveur avec `--allow-unsafe-execution`. L’entrée reprend les options
du SDK, sans le champ de permission : `repository`, `before`, `after` facultatif, `neutral`,
`neutralReason`, `test`, `baseTests` et `out`. La racine est confinée aux dépôts autorisés ; le
dossier de sortie suit les mêmes contrôles que la CLI. Un client ne peut pas s’accorder cette
permission dans son message. Le mode conteneur n’est pas encore exposé par MCP.

## Limites de cette première tranche

- seules les révisions commitées sont lues ; les changements locaux sont ignorés ;
- le test candidat doit être un fichier `.js`, `.mjs` ou `.cjs` utilisant les modules Node intégrés et des imports relatifs ;
- les dépendances d’exécution déclarées ne sont pas transportées ;
- le test de base doit être explicitement indiqué et identique dans les trois révisions ; les contrôles doivent découvrir au moins un vrai test ;
- hors des répertoires exclus, les fichiers texte UTF-8 peuvent être ajoutés, supprimés ou renommés dans la limite de 1 Mio cumulé pour les trois mondes. Les liens, sous-modules et modes exécutables restent refusés ;
- une révision neutre identique à la révision corrigée est acceptée comme contrôle répété, sans preuve indépendante de robustesse ;
- le rejeu vérifie l’intégrité du manifeste, mais ne réauthentifie pas les objets Git ni l’exécution passée.

Le verdict porte uniquement sur la faute déclarée. Un résultat `REJECTED` ne démontre pas que le test est inutile dans un autre contexte.

La sortie humaine et `summary.md` indiquent les SHA résolus, les observations sur le défaut,
les motifs du verdict et du candidat, les limites et une commande de rejeu adaptée au shell de
la machine. Le dossier de sortie ne peut pas se trouver dans les métadonnées Git. Les lectures
Git sont bornées ; le contenu est vérifié puis conservé en mémoire, dans la limite de 107 003 904
octets de données brutes, auxquels s’ajoutent des en-têtes bornés.
