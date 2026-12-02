# AssertLedger

**Votre test de régression détecte-t-il vraiment le bug ?**

AssertLedger exécute le même test sur le code corrigé, un défaut connu et un témoin neutre.
Vous obtenez un verdict, les observations qui le justifient et un fichier de preuves à revérifier.

[English](README.md) · **Français**

[Installation](#installation) · [Essayer l’exemple](#essayer-lexemple) · [Comprendre le résultat](#comprendre-le-résultat) · [Utiliser votre dépôt](#utiliser-votre-dépôt) · [Documentation](#documentation)

**v3.0.0 · 100 % Rust pur (`#![forbid(unsafe_code)]`) · adaptateurs cibles `node:test` et `bun:test` · CLI et MCP · MIT**

AssertLedger v3.0.0 est distribué sous forme de binaire natif autonome (`assertledger`, avec
l’alias historique `testforge`), compilé depuis un workspace Cargo de 12 crates (`Cargo.toml` +
`crates/*`). Installer ou contribuer à AssertLedger ne nécessite **aucun outil Node.js ni
TypeScript** : Node.js, Bun ou Docker ne servent que de runtimes cibles pour exécuter les suites de
tests des dépôts JS/TS évalués.

## Installation

### Binaires précompilés (GitHub Releases)

Téléchargez l’archive correspondant à votre plateforme sur
[GitHub Releases](https://github.com/hoklims/assertledger/releases) et vérifiez son empreinte avec
`SHA256SUMS.txt` :

- Linux x64 (`x86_64-unknown-linux-gnu`, `.tar.gz`)
- Linux arm64 (`aarch64-unknown-linux-gnu`, `.tar.gz`)
- Windows x64 (`x86_64-pc-windows-msvc`, `.zip`)
- macOS arm64 (`aarch64-apple-darwin`, `.tar.gz`)

Chaque archive contient `assertledger` (`.exe` sous Windows), l’alias historique `testforge`,
`LICENSE` et `README.md`. Ajoutez le binaire à votre `PATH`, puis lancez :

```sh
assertledger version
assertledger doctor .
```

### Compiler depuis les sources (Rust stable)

```sh
git clone --branch v3.0.0 https://github.com/hoklims/assertledger.git
cd assertledger
cargo build --release --bin assertledger
# Ou installer directement dans ~/.cargo/bin :
cargo install --path crates/app
```

La [démonstration d’une correction historique](examples/git-history/README.md) fonctionne depuis
le binaire installé. L’exemple source ci-dessous détaille les preuves étape par étape.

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
assertledger demo --allow-unsafe-execution
# Ou pour examiner directement le manifeste complet :
assertledger verify examples/node-test/request.json --allow-unsafe-execution --json
```

`demo` copie l’exemple fourni dans un dossier temporaire jetable, puis le supprime. Son résultat
démontre uniquement le binaire AssertLedger installé ; il ne constitue pas une preuve sur votre
dépôt.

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

### Enregistrer et revérifier les preuves

Enregistrez le manifeste directement depuis la ligne de commande, puis revérifiez-le sans relancer
les tests :

```sh
assertledger verify examples/node-test/request.json --allow-unsafe-execution --json > manifest.json
assertledger replay manifest.json --json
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
assertledger setup path/to/your-repository --client codex --dry-run
assertledger setup path/to/your-repository --client codex --write
```

Utilisez `--client claude-code` pour Claude Code. Sans option de mode, `setup` reste une
prévisualisation. Les commandes `setup` et `connect` configurent automatiquement le binaire natif
`assertledger` (surchargeable via la variable d’environnement `ASSERTLEDGER_BIN`). La commande
contrôle toutes les cibles avant sa première écriture ; un conflit apparu après l’initialisation ne
retire que les fichiers créés par cette invocation et restés strictement identiques. Si une
restauration sûre est impossible, la commande renvoie `PARTIAL_FAILURE`, le code 5 et la liste
explicite des fichiers non restaurés.

`WOULD_CREATE` signifie qu’une configuration peut être préparée. Vous fournissez encore le test
candidat et les contrôles. Le [guide d’initialisation](docs/repository-init.md) décrit `init`,
la configuration et le verrou des preuves. Détecter un framework ne signifie pas savoir l’exécuter.

Après l’initialisation, le [diagnostic dynamique](docs/runtime-doctor.md) vérifie le runtime cible,
le reporter, la découverte des tests et l’attribution des assertions avec
`assertledger doctor --runtime --allow-unsafe-execution`. Pour comprendre un refus, lancez
`assertledger explain CODE` : la commande indique la prochaine action sûre.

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
Remplacez les chemins, les révisions et la justification du témoin par vos propres valeurs :

```sh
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

## Utiliser AssertLedger avec un agent

Un agent propose un test candidat ; le moteur déterministe Rust évalue les observations.
Utilisez la ligne de commande, le [skill pour les agents](integrations/skill/SKILL.md) ou le
[serveur MCP v2 sur stdio](docs/reference.md#mcp-v2-over-stdio).

Lancez le serveur MCP directement sur stdio (lecture seule par défaut — 37 outils ; 48 outils
uniquement avec l’option explicite `--allow-unsafe-execution`) :

```sh
assertledger mcp --root path/to/your-repository
```

Ou générez une configuration Codex propre au projet pointant automatiquement vers le binaire natif
(surchargeable via `ASSERTLEDGER_BIN` si besoin) :

```sh
assertledger connect path/to/your-repository --client codex
```

Cette commande prévisualise la configuration et le skill fourni. Ajoutez `--write` pour les
installer ; tout contenu existant différent est conservé et signalé comme un conflit.
Le serveur MCP généré démarre en lecture seule. L’exécution de tests candidats demande une
autorisation explicite distincte. Le [guide de prise en main](docs/developer-experience.md) précise
les exigences de confiance du projet et de rechargement du client.

Utilisez `--client claude-code` pour Claude Code ou `--client mcp` pour un descripteur générique.
`assertledger disconnect --client codex --write` retire seulement les fichiers restés strictement
identiques. Le [guide des clients](docs/client-connections.md) décrit l’installation et la
désinstallation.

## Documentation

Le guide Git est en français ; les autres références techniques sont en anglais.

| Vous souhaitez… | Commencez ici |
| --- | --- |
| Préparer un dépôt | [Initialisation](docs/repository-init.md) · [Audit statique](docs/repository-audit.md) |
| Vérifier une régression Bun | [Migration Bun](docs/migration-verification-v3.md) |
| Comprendre un blocage | [Diagnostic dynamique](docs/runtime-doctor.md) · [Explication des motifs](docs/diagnostics.md) |
| Essayer une correction historique | [Exemple Unicode-regexp](examples/git-history/README.md) |
| Qualifier une correction ou connecter Codex | [Parcours Git](docs/git-regression.md) · [Prise en main](docs/developer-experience.md) |
| Comprendre l’attribution, les contrôles et les empreintes | [Modèle de preuve](docs/proof-model.md) |
| Intégrer le CLI ou MCP | [Référence d’intégration](docs/reference.md) |
| Consulter l’architecture Rust v3.0.0 et les ADR | [ADR de migration Rust](docs/adr/rust-migration.md) · [Architecture](docs/architecture.md) |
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
décision pure dans `crates/core-rs`, l’analyse statique dans `crates/engine-rs`, l’exécution de
processus dans `crates/engine-runtime-rs` (`Command::new` par tableau d’arguments uniquement,
zéro chaîne shell) et préservez `#![forbid(unsafe_code)]` sur l’ensemble des 12 crates. Consultez
[CONTRIBUTING.md](CONTRIBUTING.md), [AGENTS.md](AGENTS.md) et [SECURITY.md](SECURITY.md).

**Compatibilité :** le nom actuel est AssertLedger. L’alias binaire historique `testforge` et les
identifiants des contrats versionnés restent disponibles pour préserver les intégrations et la
revérification des preuves existantes. Consultez le
[guide de migration](docs/migration-testforge-to-assertledger.md).

Distribué sous licence [MIT](LICENSE).
