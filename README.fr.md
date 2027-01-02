# AssertLedger

**Votre test de régression détecte-t-il vraiment le bug ?**

AssertLedger exécute le même test sur le code corrigé, un défaut connu et un témoin neutre.
Vous obtenez un verdict, les observations qui le justifient et un fichier de preuves à revérifier.

[English](README.md) · **Français**

[Démarrage rapide](#démarrage-rapide-3-étapes) · [Installation](#installation) · [Explorateur de preuves](#explorateur-de-preuves-interactif-assertledger-view) · [Essayer l’exemple](#essayer-lexemple) · [Utiliser votre dépôt](#utiliser-votre-dépôt) · [Agents IA et MCP](#connexion-en-un-clic-aux-agents-ia-et-mcp) · [Action GitHub](#action-github-officielle) · [Documentation](#documentation)

**v3.20.0 · 100 % Rust pur (`#![forbid(unsafe_code)]`) · 6 adaptateurs natifs (`node:test`, `bun:test`, `vitest`, `jest`, `cargo-test`, `pytest`) · Schéma v7.0.0 · MCP Apps (`SEP-1865`) · MIT**

AssertLedger v3.20.0 est distribué sous forme de binaire natif autonome (`assertledger`, avec
l’alias historique `testforge`), compilé depuis un workspace Cargo de 12 crates (`Cargo.toml` +
`crates/*`). Installer ou contribuer à AssertLedger ne nécessite **aucun outil Node.js ni
TypeScript** : Cargo, Vitest, Bun, Node.js ou Docker ne servent que de runtimes cibles pour
exécuter les suites de tests des dépôts évalués.

## Démarrage rapide (2 étapes)

1. **Installer le binaire natif vérifié :**
   ```sh
   # macOS / Linux :
   curl -fsSL https://hoklims.github.io/assertledger/install.sh | sh
   ```
   ```powershell
   # Windows (PowerShell) :
   irm https://hoklims.github.io/assertledger/install.ps1 | iex
   ```
2. **Lancer le parcours guidé dans n'importe quel projet :**
   ```sh
   # Aperçu sûr en lecture seule (état des lieux, assistants détectés, preuves existantes) :
   assertledger start --lang fr

   # Accueil complet en 1 commande (branche vos assistants + lance la démo 3 mondes + ouvre la Vue simple) :
   assertledger start --write --allow-unsafe-execution --open --lang fr
   ```
   Ou installer directement via les écosystèmes natifs d’agents :
   ```sh
   npx skills add hoklims/assertledger
   claude plugin add hoklims/assertledger
   ```
   Dans les hôtes compatibles MCP Apps (`SEP-1865`), les outils de preuve affichent aussi la carte
   visuelle interactive (`ui://assertledger/proof-card.html`) directement dans le chat ou le panneau
   latéral Antigravity.

## Installation

### Installation en une ligne (recommandée)

**macOS / Linux :**

```sh
curl -fsSL https://hoklims.github.io/assertledger/install.sh | sh
```

**Windows (PowerShell) :**

```powershell
irm https://hoklims.github.io/assertledger/install.ps1 | iex
```

Les deux scripts téléchargent l’archive adaptée à votre plateforme et **vérifient obligatoirement
son empreinte SHA-256 dans `SHA256SUMS.txt` avant d’installer** `assertledger` (et l’alias
historique `testforge`). Vérifiez ensuite l’installation avec :

```sh
assertledger version
assertledger doctor .
```

### Gestionnaires de paquets et compilation depuis les sources

- **Homebrew** (macOS arm64 / Linux) : formule dans [`packaging/homebrew/assertledger.rb`](packaging/homebrew/assertledger.rb)
  ```sh
  brew install ./packaging/homebrew/assertledger.rb
  ```
- **Scoop** (Windows x64) : manifeste dans [`packaging/scoop/assertledger.json`](packaging/scoop/assertledger.json)
  ```powershell
  scoop install ./packaging/scoop/assertledger.json
  ```
- **Cargo** (Rust stable, édition 2024) :
  ```sh
  git clone --branch v3.20.0 https://github.com/hoklims/assertledger.git
  cd assertledger
  cargo install --path crates/app
  ```

### Binaires précompilés et provenance SLSA (GitHub Releases)

Téléchargez l’archive correspondant à votre plateforme sur
[GitHub Releases](https://github.com/hoklims/assertledger/releases) :

- Linux x64 (`x86_64-unknown-linux-gnu`, `.tar.gz`)
- Linux arm64 (`aarch64-unknown-linux-gnu`, `.tar.gz`)
- Windows x64 (`x86_64-pc-windows-msvc`, `.zip`)
- macOS arm64 (`aarch64-apple-darwin`, `.tar.gz`)

Vérifiez à la fois son empreinte dans `SHA256SUMS.txt` et son attestation signée de **provenance
SLSA** via GitHub CLI :

```sh
gh attestation verify <archive> --repo hoklims/assertledger
```

Chaque archive contient `assertledger` (`.exe` sous Windows), l’alias historique `testforge`,
`LICENSE` et `README.md`. La [démonstration d’une correction historique](examples/git-history/README.md)
fonctionne directement depuis le binaire installé.

## Explorateur de preuves interactif (`assertledger view`)

Générez un Explorateur de preuves HTML autonome et consultable hors ligne depuis la démonstration,
une campagne de vérification ou n’importe quel `manifest.json` enregistré — sans CDN ni dépendance
externe :

```sh
# Lancer l’exemple fourni et générer un rapport interactif autonome :
assertledger demo --allow-unsafe-execution --report-html report.html

# Ouvrir un manifeste enregistré dans le navigateur ou l’exporter en HTML autonome :
assertledger view manifest.json --open
assertledger view manifest.json --out report.html
```

Ce que propose l’Explorateur de preuves :

- **Vue simple par défaut** : s’ouvre directement sur une bannière de verdict en langage clair,
  l’explication humaine du test retenu et des tests écartés, ainsi qu’un bouton 1-clic **Tester
  l’inviolabilité** — les empreintes SHA-256 complètes, le pipeline à 6 portes et les observations
  brutes par tentative restent repliés sous **Détails techniques**.
- **Matrice des 3 mondes** : chaque test candidat évalué sur le code corrigé (`REFERENCE`), le
  défaut connu (`TARGET`) et le témoin neutre (`NEUTRAL`), en distinguant clairement les détections
  solides, les tests `WEAK_ORACLE` et les erreurs d’exécution (un plantage ou un délai dépassé ne
  compte jamais comme détection).
- **Inspecteur côte à côte Bug ↔ Test** : cliquez sur une ligne ou une cellule pour examiner les
  fichiers du défaut, les portes du candidat, les observations par tentative, les codes de sortie,
  les durées et la prochaine action recommandée.
- **Tamper Lab en direct (4 rails d’intégrité)** : recalcule directement dans le navigateur le JSON
  canonique, les empreintes SHA-256 `decisionDigest` et `artifactDigest`, la validité du schéma et
  la sémantique de décision — modifiez un champ pour voir les rails passer immédiatement au rouge.
- **Glisser-déposer local sans envoi réseau** : inspectez n’importe quel `manifest.json` dans votre
  navigateur sur GitHub Pages à l’adresse
  **[https://hoklims.github.io/assertledger/](https://hoklims.github.io/assertledger/)** (100 %
  côté client, aucun fichier envoyé sur le réseau).
- **Vitrine publique reproductible** : explorez une preuve réelle `node-test` comparant
  `WEAK_ORACLE`, `PROCESS_CRASH` et `VERIFIED` sur
  **[https://hoklims.github.io/assertledger/showcase.html](https://hoklims.github.io/assertledger/showcase.html)**,
  ou rejouez les preuves scellées dans [`examples/agent-bug-showcase/`](examples/agent-bug-showcase/README.md)
  (`node-test`, `bun-test` et `cargo-test`, plus recettes v7 `pytest` et `jest`).

## Un test vert peut laisser passer le bug

La fonction `isEven(2)` doit renvoyer `true`. Une régression inverse accidentellement sa réponse.

```js
// Les deux tests passent avec le code correct.
assert.equal(typeof isEven(2), "boolean"); // Passe aussi quand la réponse est fausse.
assert.equal(isEven(2), true);             // Détecte cette régression précise.
```

AssertLedger rend cette différence visible :

| Même test candidat | Code corrigé | Défaut connu | Témoin neutre | Résultat |
| --- | --- | --- | --- | --- |
| « Renvoie un booléen » | Réussite | Réussite | Réussite | `WEAK_ORACLE` pour ce défaut |
| « Deux est pair » | Réussite | Échec d’assertion | Réussite | Admissible à la sélection |
| Le test plante ou dépasse le délai | — | Erreur d’exécution | — | Ne compte pas comme détection |

Vous fournissez le défaut et le témoin neutre. AssertLedger ne décide pas de leur signification.
Des exécutions répétées et des tests de contrôle vérifient que la différence observée peut être
attribuée au test candidat.

```mermaid
flowchart LR
    T[Même test candidat] --> R[Code corrigé]
    T --> B[Défaut connu]
    T --> N[Témoin neutre]
    R --> E[Observations enregistrées]
    B --> E
    N --> E
    E --> V[Verdict déterministe]
    V --> M[Preuves revérifiables]
```

## Essayer l’exemple

L’exemple fourni cible Node.js (`node:test`, nécessitant Node.js 22.15+ comme runtime cible).
Il contient une fonction de parité correcte, sa version inversée, un témoin neutre équivalent et
les deux tests présentés plus haut. Consultez [sa requête](examples/node-test/request.json), puis
lancez :

```sh
assertledger demo --brief --lang fr
assertledger demo --allow-unsafe-execution
# Générer en même temps le rapport interactif HTML :
assertledger demo --allow-unsafe-execution --report-html report.html
# Ou examiner directement le manifeste complet au format JSON :
assertledger verify examples/node-test/request.json --allow-unsafe-execution --json
```

`demo` copie l’exemple fourni dans un dossier temporaire jetable, puis le supprime. Son résultat
démontre uniquement le binaire AssertLedger installé ; il ne constitue pas une preuve sur votre
dépôt. Ajoutez `--brief [--lang fr|en]` sur `verify`, `replay`, `demo`, `doctor` ou `check` pour
obtenir un verdict sans jargon en 3 à 5 lignes (zéro code ANSI). Sur un terminal interactif, les
commandes standard affichent un résumé lisible (respectant `NO_COLOR` et `TERM=dumb`) ; l’option
`--json` garantit toujours un JSON pur sur la sortie standard sans aucun code ANSI.

> **Exécutez uniquement du code de confiance.** L’option `--allow-unsafe-execution` autorise
> l’exécution locale du code. Ce mode est explicitement **UNSANDBOXED**, sans bac à sable :
> il ne protège pas votre machine contre du code malveillant.

Décision attendue :

```json
{
  "status": "VERIFIED",
  "selectedCandidateIds": ["strong"],
  "reasonCodes": ["POLICY_SATISFIED"]
}
```

Il s’agit de la section `decision` du manifeste complet. Le candidat `weak` reçoit le motif
`WEAK_ORACLE`. Le manifeste consigne aussi les contrôles, les tentatives, les résultats observés,
les empreintes et les limites d’exécution.

### Enregistrer, revérifier et explorer les preuves

Enregistrez le manifeste directement depuis la ligne de commande, revérifiez-le sans relancer les
tests ou ouvrez-le dans l’Explorateur de preuves :

```sh
assertledger verify examples/node-test/request.json --allow-unsafe-execution --json > manifest.json
assertledger replay manifest.json --json
assertledger view manifest.json --open
```

Les cinq champs de vérification doivent valoir `true` : `valid`, `schemaValid`, `decisionDigestValid`,
`artifactDigestValid` et `decisionSemanticsValid`. Cette revérification ne nécessite aucun modèle
d’IA et ne relance pas les tests.

## Comprendre le résultat

| Verdict de la campagne | Ce qu’il indique | Suite à donner |
| --- | --- | --- |
| `VERIFIED` | Les tests sélectionnés respectent la politique déclarée pour ces variantes et ces tentatives. | Examinez le défaut, les contrôles et les preuves avant d’accepter le test. |
| `REJECTED` | Aucun candidat ne respecte la politique déclarée. | Consultez les motifs ; renforcez l’assertion ou corrigez les variantes déclarées. |
| `INCONCLUSIVE` | Les observations ne permettent pas de décider de façon stable. | Examinez les exécutions instables, la découverte des tests et les erreurs d’exécution. |
| `ENGINE_ERROR` | La campagne n’a pas produit de résultat exploitable. | Corrigez l’environnement ou la configuration, puis relancez. |

Un délai dépassé, une erreur de syntaxe, un échec de collecte des tests ou un plantage de processus
**ne compte jamais comme un bug détecté**. Un rejet concerne le défaut déclaré ; le test peut
rester utile dans d’autres situations.

La commande `replay` contrôle l’intégrité et la cohérence de la décision. Elle n’authentifie pas
l’auteur des observations, ne prouve pas la correction générale du programme et ne garantit pas
qu’un test restera toujours stable.

## Utiliser votre dépôt

Commencez par un diagnostic statique. Il lit le dépôt sans exécuter ses tests ni écrire de fichiers :

```sh
assertledger doctor path/to/your-repository
assertledger doctor path/to/your-repository --json
```

Pour prévisualiser l’initialisation et la connexion en lecture seule d’un agent dans une seule
opération contrôlée :

```sh
assertledger setup path/to/your-repository --client mcp-json --dry-run
assertledger setup path/to/your-repository --client mcp-json --write
```

Les cibles `--client` prises en charge sont `mcp-json` (`.mcp.json` universel), `cursor`,
`vscode`, `codex` et `claude-code`. Sans option de mode, `setup` reste une prévisualisation. Les
commandes `setup` et `connect` configurent automatiquement le binaire natif `assertledger`
(surchargeable via la variable d’environnement `ASSERTLEDGER_BIN`). La commande contrôle toutes les
cibles avant sa première écriture ; un conflit apparu après l’initialisation ne retire que les
fichiers créés par cette invocation et restés strictement identiques. Si une restauration sûre est
impossible, la commande renvoie `PARTIAL_FAILURE`, le code 5 et la liste explicite des fichiers
non restaurés.

`WOULD_CREATE` signifie qu’une configuration peut être préparée. Vous fournissez encore le test
candidat et les contrôles. Le [guide d’initialisation](docs/repository-init.md) décrit `init`,
la configuration et le verrou des preuves. Détecter un framework ne signifie pas savoir l’exécuter.

Après l’initialisation, le [diagnostic dynamique](docs/runtime-doctor.md) vérifie le runtime cible,
le reporter, la découverte des tests et l’attribution des assertions avec
`assertledger doctor --runtime --allow-unsafe-execution`. Pour comprendre un refus, lancez
`assertledger explain CODE` : la commande indique la prochaine action sûre.

### Rust natif (`cargo-test`) et Vitest (`vitest`) — Schéma v6.0.0

AssertLedger v3.12.0 ajoute deux adaptateurs natifs fail-closed pour **Cargo (`cargo-test`)** et
**Vitest (`vitest`)** aux côtés de `node-test` et `bun-test`, via le schéma additif `6.0.0`
(`assertledger schema verification-request-v6` / `evidence-manifest-v6`) :

- **`cargo-test`** (Rust) : exécute `cargo test --no-fail-fast` avec un `CARGO_TARGET_DIR` isolé
  par exécution (zéro modification du `target/` du dépôt, isolation stricte entre mondes et
  compatible `RUSTC_WRAPPER`), classe
  les erreurs de compilation en `COMPILE_FAILURE`, les panics d’exécution (`unwrap()`, débordement,
  `todo!()`) en `PROCESS_CRASH`, et n’attribue que les vraies assertions Rust (`assert!`,
  `assert_eq!`, `assert_ne!`) dans les tests candidats.
- **`vitest`** (TypeScript/JavaScript) : exécute `vitest run --reporter=json --outputFile=...`
  (directement via `node <repo>/node_modules/vitest/vitest.mjs` sous Windows/macOS/Linux sans
  shell ni wrapper `.cmd`), classe les erreurs de syntaxe/transform en `COMPILE_FAILURE`, les
  `unhandledErrors` en `COLLECTION_FAILURE`, les `TypeError`/`ReferenceError`/`Error` génériques en
  `PROCESS_CRASH`, et n’attribue que les vrais `AssertionError` Vitest/Chai/Node des fichiers candidats.
- Les deux fonctionnent avec `assertledger verify` (`schemaVersion: "6.0.0"` ou `"7.0.0"`), `assertledger check`
  (détection auto des fichiers `.rs` et des imports `vitest`) et `assertledger doctor` / `init`.

### Jest (`jest`) et Python (`pytest`) natifs — Schéma v7.0.0

AssertLedger v3.20.0 porte la vérification native fail-closed à **6 adaptateurs officiels** via
le schéma additif `7.0.0` (`assertledger schema verification-request-v7` / `evidence-manifest-v7`,
les 62 schémas v1–v6 restant identiques à l’octet près) :

- **`jest`** (JavaScript/TypeScript) : exécute `jest --maxWorkers=1 --workerThreads=false --no-cache --watchAll=false`
  directement via `node` (sans shell ni wrapper `.cmd`) dans un worker isolé à deux processus
  `--permission` avec un garde Oxc `@jest/globals`, préchargement `node:assert` gelé, reporter
  CommonJS résistant aux proxys et isolation Docker.
- **`pytest`** (Python) : exécute `pytest` avec un garde d’intégrité Python 3 en Rust pur,
  isolation HMAC durcie à deux processus coordinateur/plugin, révocation des capacités
  audit/monitoring et isolation Docker.

### Boucle quotidienne sans friction (`check --changed`, `--neutral auto`, `--mode dev|release`)

- `assertledger check --changed` résout automatiquement `--base auto` (`@{upstream}` ou
  `merge-base` le plus proche), les tests modifiés et un ancêtre `--neutral auto` disjoint en
  fail-closed (`GIT_NEUTRAL_AUTO_NOT_FOUND` si introuvable).
- `--mode dev` (`requiredAttempts: 1`) accélère les vérifications en cours et affiche
  `[DEV / 1 attempt — not release-sealed]` ; `hook git --strict` continue de refuser tout manifeste
  dev (`DEV_PROOF_NOT_RELEASE_SEALED`) tant qu’il n’est pas scellé en `--mode release` (défaut,
  `requiredAttempts: 2`).
- L’Action GitHub officielle utilise `neutral: auto` par défaut sur `pull_request` et accepte
  l’option `mode` tout en conservant sa protection contre les commentaires PR non sandboxés.

### Moteur de preuve autonome (sans hooks, zéro doublon avec votre porte qualité)

Vous avez déjà votre propre harness IA ou porte qualité ? Inutile de lancer `assertledger install`
ni d’ajouter le moindre hook Git. Utilisez AssertLedger uniquement comme moteur de preuve CLI :

```sh
assertledger verify request.json --allow-unsafe-execution --json > manifest.json
assertledger replay manifest.json --brief --lang fr
```

### Runners sur mesure (`testforge-command` — ex. Luau, Go, Zig)

Tout langage ou runner personnalisé (comme **Luau** / Lune / Roblox CLI) se branche via
`adapter.kind = "testforge-command"` (`protocolVersion: "1.0.0"`). AssertLedger appelle votre
exécutable (argv pur, sans shell) avec `TESTFORGE_RESULT_FILE` et `TESTFORGE_CANDIDATE_FILES` ;
votre script écrit simplement un petit verdict JSON dans `$TESTFORGE_RESULT_FILE` :

```json
{
  "protocolVersion": "1.0.0",
  "outcome": "ASSERTION_FAILURE",
  "testsDiscovered": 2,
  "candidateTestsDiscovered": 1,
  "attributed": true
}
```

Code de sortie `0` pour `PASS`, non nul pour `ASSERTION_FAILURE` (ou `PROCESS_CRASH` /
`COMPILE_FAILURE` / `TIMEOUT`, toujours rejetés fail-closed comme non-détections).

### Bun 1.4.4

Pour un dépôt `bun:test`, lancez `assertledger doctor . --framework bun:test`. Après `init` et le
diagnostic dynamique, écrivez des tests candidats v3 avec l’outil fourni `assertSame`.
L’adaptateur cible précisément Bun 1.4.4 et attribue les échecs de cet outil. Les échecs `expect`
natifs restent des erreurs d’exécution et ne comptent pas comme détection du défaut. Le
[guide de migration Bun](docs/migration-verification-v3.md) décrit la requête, l’exécution et le
rejeu. Ce mode exécute du code local de confiance sans bac à sable.
Le runtime qualifié est passé de 1.4.2 à 1.4.4 : voir la
[note de migration Bun 1.4.4](docs/migration-bun-1.4.4.md).
Pour vérifier un test `bun:test` existant désigné par son nom, ou rejouer un témoin rouge/vert
enregistré, utilisez une requête v4 ou `import-witness`, qui s’exécutent aussi en conteneur ou dans un
mode Windows natif déclaré ; voir le [guide de migration v4](docs/migration-verification-v4.md).
Une requête v5 ou un témoin v2 exécute le test dans son paquet, avec le `bunfig.toml` du paquet et
les liens d’une installation isolée ; voir le [guide de migration v5](docs/migration-verification-v5.md).

### Qualifier un test de régression commité

Choisissez le commit qui contient le bug (`BEFORE`), sa correction (`AFTER`) et un témoin neutre
(`NEUTRAL`). Le candidat provient de `AFTER` ; ses octets restent identiques dans les trois variantes.

`check` propose des valeurs par défaut pratiques (`--before HEAD~1`, `--after HEAD`,
`--out .assertledger/check-evidence`) ainsi qu’un mode `--dry-run` sûr qui affiche le plan de
campagne résolu sans exécuter de test ni demander `--allow-unsafe-execution` :

```sh
# Prévisualisation sûre (aucune exécution, code de sortie 0) :
assertledger check . --neutral NEUTRAL --neutral-reason "Expliquez pourquoi ce témoin préserve le comportement attendu" --test tests/regression.test.js --base-test tests/base.test.js --dry-run

# Exécution complète (autorisation explicite requise) :
assertledger check path/to/your-repository --before BEFORE --after AFTER --neutral NEUTRAL --neutral-reason "Expliquez pourquoi ce témoin préserve le comportement attendu" --test tests/regression.test.js --base-test tests/base.test.js --out .assertledger/evidence-001 --allow-unsafe-execution
```

| Prérequis de ce premier parcours Git | Pourquoi |
| --- | --- |
| Un candidat JavaScript `node:test` commité | Chaque variante reçoit le même test enregistré. |
| Aucune dépendance d’exécution déclarée | Ce parcours n’installe ni ne transporte les dépendances. |
| Un test de base inchangé dans chaque révision | Le contrôle ne doit pas varier avec la correction. |
| Les mêmes chemins de fichiers, hormis le candidat | Les ajouts, suppressions et renommages ne sont pas encore qualifiés. |

La commande enregistre `summary.md`, `executed-request.json` et `manifest.json` dans un nouveau dossier.
Le manifeste est publié en dernier ; sa présence marque un résultat complet. La requête enregistrée
pointe vers une copie temporaire supprimée après l’exécution ; conservez les révisions Git pour
relancer la campagne. Le [guide du parcours Git](docs/git-regression.md) détaille les limites et
le rôle du témoin neutre.

## Connexion en un clic aux agents IA et MCP

Un agent propose un test candidat ; le moteur déterministe Rust évalue les observations.
Toute configuration MCP générée démarre **en lecture seule par défaut (37 outils)** ; les outils
d’exécution (**48 outils**) demandent une autorisation opérateur explicite (`--allow-unsafe-execution`).
Les hooks de cycle de vie générés sont strictement **consultatifs et non bloquants par défaut**
(`--strict` est optionnel).

### Plug & Play universel en 1 commande (`assertledger plug` / `unplug`)

```sh
# Prévisualiser les assistants et hooks Git auto-détectés (mode --dry-run sûr par défaut) :
assertledger plug .

# Appliquer la config MCP lecture seule, le skill portable et les hooks consultatifs (avec verrou SHA-256) :
assertledger plug . --write

# Retirer proprement uniquement les fichiers et entrées gérés par AssertLedger :
assertledger unplug . --write
```

### Bundles natifs et MCP Apps (`SEP-1865`)

- **Skill d’agent universel (`agentskills.io`)** :
  ```sh
  npx skills add hoklims/assertledger
  ```
  Installe `.agents/skills/assertledger/SKILL.md`.
- **Plugin Claude Code** (`.claude-plugin/plugin.json` + `hooks/hooks.json`, MCP lecture seule +
  hook `Stop` consultatif) :
  ```sh
  claude plugin add hoklims/assertledger
  ```
- **Plugin Antigravity** (`packaging/antigravity/`) : regroupe `plugin.json`, `mcp_config.json` en
  lecture seule, `hooks.json`, `skills/assertledger/SKILL.md`, et expose le point d’entrée
  `aux_pane` (`AssertLedger Proof`) via `assertledger_provider`.
- **Carte de preuve MCP Apps en ligne (`ui://assertledger/proof-card.html`, `text/html;profile=mcp-app`)** :
  les hôtes compatibles MCP Apps affichent automatiquement une carte visuelle autonome pour
  `replay`, `doctor`, `provider`, `verify`, `check` et `qualify` — synchronisée sur le thème
  clair/sombre de l’hôte, avec bouton **Tester l’inviolabilité** en 1 clic et détails techniques
  repliés.
- **Hooks de cycle de vie Rust sans état** :
  ```sh
  assertledger hook claude-code
  assertledger hook cursor
  assertledger hook codex
  assertledger hook git
  ```
  Lit une entrée standard JSON bornée (1 Mio max), détecte automatiquement le dernier manifeste
  local, exécute un rejeu déterministe en mémoire (~5 ms) et renvoie un résumé consultatif (ajoutez
  `--strict` pour bloquer en cas de preuve invalide ou altérée).

### `.mcp.json` universel et connecteurs dédiés

```sh
# .mcp.json universel (Claude Code, Cursor, VS Code, Antigravity) :
assertledger setup . --client mcp-json --write

# Ou cibler un client précis (connect prévisualise par défaut ; ajoutez --write pour écrire) :
assertledger connect . --client cursor --write
assertledger connect . --client vscode --write
assertledger connect . --client codex --write
assertledger connect . --client claude-code --write
```

### Installation rapide via CLI ou lien direct

- **Claude Code CLI** :
  ```sh
  claude mcp add assertledger -- assertledger mcp --root .
  ```
- **Lien direct Cursor** (lecture seule) :
  `cursor://anysphere.cursor-deeplink/mcp/install?name=assertledger&config=eyJjb21tYW5kIjoiYXNzZXJ0bGVkZ2VyIiwiYXJncyI6WyJtY3AiLCItLXJvb3QiLCIuIl19`
- **Lien direct VS Code** (lecture seule) :
  `vscode:mcp/install?%7B%22name%22%3A%22assertledger%22%2C%22command%22%3A%22assertledger%22%2C%22args%22%3A%5B%22mcp%22%2C%22--root%22%2C%22.%22%5D%7D`
- **Serveur stdio direct** :
  ```sh
  assertledger mcp --root path/to/your-repository
  ```

`assertledger connect . --client mcp` affiche un descripteur stdio générique sans écrire de fichier.
`assertledger disconnect . --client <cible> --write` retire uniquement les fichiers restés strictement
identiques. Consultez le [guide des connexions clients](docs/client-connections.md), le
[skill portable pour les agents](.agents/skills/assertledger/SKILL.md) et la
[référence du serveur MCP v2](docs/reference.md#mcp-v2-over-stdio).

## Action GitHub officielle

Utilisez `hoklims/assertledger@v3` dans GitHub Actions pour installer et vérifier instantanément le
binaire, publier un résumé Markdown dans la PR (`$GITHUB_STEP_SUMMARY`) et joindre le rapport HTML
autonome de l’Explorateur de preuves :

```yaml
name: AssertLedger Evidence

on: [pull_request]

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
          persist-credentials: false

      - name: Prouver le test de régression sur cette PR
        id: assertledger
        uses: hoklims/assertledger@v3
        with:
          command: check
          # before utilise merge-base(PR base, PR head) ; after utilise PR head ;
          # test & base-test sont détectés automatiquement depuis le diff si omis !
          # neutral DOIT désigner un commit sans bug qui préserve le comportement attendu.
          neutral: ${{ github.event.pull_request.head.sha }}
          neutral-reason: "Remplacez par une révision indépendante sans bug qui préserve le comportement attendu"
          allow-unsafe-execution: "true" # Ou container-image: node@sha256:... pour les forks
          report-html: assertledger-report.html
          summary: "true" # Pour un commentaire PR sticky, lancez `command: replay` + `comment-on-pr: "true"` dans un second job isolé (voir examples/github-actions/assertledger-pr-check.yml)

      - name: Publier l’Explorateur de preuves
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: assertledger-proof-explorer
          path: ${{ steps.assertledger.outputs.report-html }}
```

`allow-unsafe-execution` et `comment-on-pr` valent `'false'` par défaut. Laissez `command` vide pour utiliser l’action en
mode installation seule (le binaire vérifié `assertledger` est ajouté au `PATH`), ou choisissez
`check`, `doctor`, `demo`, `verify` ou `replay`. Consultez [`examples/github-actions/assertledger-pr-check.yml`](examples/github-actions/assertledger-pr-check.yml)
et [docs/reference.md](docs/reference.md#github-action-actionyml) pour la liste complète des entrées et sorties.

## Documentation

Le guide Git est en français ; les autres références techniques sont en anglais.

| Vous souhaitez… | Commencez ici |
| --- | --- |
| Connecter un agent IA ou un IDE | [Connexions clients](docs/client-connections.md) · [Prise en main](docs/developer-experience.md) |
| Préparer un dépôt | [Initialisation](docs/repository-init.md) · [Audit statique](docs/repository-audit.md) |
| Vérifier une régression Bun | [Migration Bun](docs/migration-verification-v3.md) |
| Comprendre un blocage | [Diagnostic dynamique](docs/runtime-doctor.md) · [Explication des motifs](docs/diagnostics.md) |
| Essayer une correction historique | [Exemple Unicode-regexp](examples/git-history/README.md) |
| Qualifier une correction commitée | [Parcours Git](docs/git-regression.md) |
| Comprendre l’attribution, les contrôles et les empreintes | [Modèle de preuve](docs/proof-model.md) |
| Intégrer le CLI, l’Action ou MCP | [Référence d’intégration](docs/reference.md) |
| Consulter l’architecture Rust et les ADR | [ADR de migration Rust](docs/adr/rust-migration.md) · [Architecture](docs/architecture.md) |
| Vérifier la release distribuée | [Contrôles de distribution](docs/distribution.md) · [Preuves CI](docs/ci.md) |
| Développer un adaptateur | [Protocole des adaptateurs](docs/adapter-protocol.md) |
| Consulter le périmètre de la version 1.0 | [Critères de release](docs/release-1.0.md) · [Feuille de route](docs/roadmap.md) |
| Explorer les évaluations avancées | [Profils](docs/agentic-test-profile.md) · [Benchmarks](docs/agentic-benchmark.md) · [Calibration](docs/agentic-corpus-plan.md) · [Durée de campagne](benchmarks/campaign-profile/README.md) |

Les profils scientifiques et la calibration conservent leurs propres exigences de preuve.
Leur présence n’établit ni un avantage sur un produit externe ni une adéquation au marché mesurée.

## Contribuer

Compiler et tester AssertLedger nécessite uniquement une chaîne d’outils Rust stable (édition 2024) :

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --bin assertledger
```

Ajoutez un test comportemental rouge avant de changer un contrat public. Gardez la logique de
décision pure dans `crates/core`, l’analyse statique dans `crates/engine`, l’exécution de
processus dans `crates/engine-runtime` (`Command::new` par tableau d’arguments uniquement,
zéro chaîne shell) et préservez `#![forbid(unsafe_code)]` sur l’ensemble des 12 crates. Consultez
[CONTRIBUTING.md](CONTRIBUTING.md), [AGENTS.md](AGENTS.md) et [SECURITY.md](SECURITY.md).

**Compatibilité :** le nom actuel est AssertLedger. L’alias binaire historique `testforge` et les
identifiants des contrats versionnés restent disponibles pour préserver les intégrations et la
revérification des preuves existantes. Consultez le
[guide de migration](docs/migration-testforge-to-assertledger.md).

Distribué sous licence [MIT](LICENSE).
