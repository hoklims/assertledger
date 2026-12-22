# Project-local client connections

AssertLedger can prepare read-only MCP connections, portable agent skills, and advisory lifecycle
hooks inside a repository — either in one auto-detected command (`assertledger plug`), via native
ecosystem bundles, or per client (`connect` / `setup` / `disconnect`). Run these commands with the
installed native `assertledger` binary (installed via `install.sh` / `install.ps1`, Homebrew, Scoop,
GitHub Releases, or `cargo install --path crates/app`).

## 1-Command Universal Plug & Play (`assertledger plug` / `unplug`)

`assertledger plug` auto-detects installed coding assistants and Git in your repository, previews
every change by default (`--dry-run`), safely merges read-only MCP entries and advisory hooks
without overwriting unrelated settings, and records SHA-256 ownership in
`.assertledger/plug.lock.json` so `assertledger unplug --write` can cleanly reverse everything
AssertLedger owns.

```console
assertledger plug [repository] [--harness auto|all|claude-code|cursor|codex|vscode|antigravity|git] [--dry-run|--write] [--json] [--brief] [--lang fr|en]
assertledger unplug [repository] [--harness auto|all|claude-code|cursor|codex|vscode|antigravity|git] [--dry-run|--write] [--json] [--brief] [--lang fr|en]
```

Common usage:

```console
# Safe preview (default when --write is omitted):
assertledger plug .

# Apply to all auto-detected harnesses in this repository:
assertledger plug . --write

# Target a single harness or emit a 3-5 line brief summary:
assertledger plug . --harness claude-code --write --brief --lang en

# Remove only AssertLedger-owned files and merged entries:
assertledger unplug . --write
```

### Auto-detection rules (`--harness auto`)

| Harness | Detection markers | Managed artifacts |
| --- | --- | --- |
| `claude-code` | `.claude` or `CLAUDE.md` | `.agents/skills/assertledger/SKILL.md`, `.mcp.json` (`assertledger` read-only entry), `.claude/settings.json` (advisory `hooks.Stop` running `assertledger hook claude-code`) |
| `cursor` | `.cursor` | `.agents/skills/assertledger/SKILL.md`, `.cursor/mcp.json` (`assertledger` read-only entry), `.cursor/hooks.json` (advisory hook running `assertledger hook cursor`) |
| `codex` | `.codex` or `AGENTS.md` | `.agents/skills/assertledger/SKILL.md`, `.mcp.json` (`assertledger` read-only entry) |
| `vscode` | `.vscode` | `.agents/skills/assertledger/SKILL.md`, `.vscode/mcp.json` (`assertledger` read-only entry) |
| `antigravity` | `.gemini` or `.antigravity` | `.agents/skills/assertledger/SKILL.md`, `.mcp.json` (`assertledger` read-only entry) |
| `git` | `.git` | `.git/hooks/pre-push` (advisory hook with `# assertledger-managed-hook` marker running `assertledger hook git`) |

### Safety and ownership invariants

- **Read-only MCP by default**: `plug` only registers `"command": "assertledger", "args": ["mcp", "--root", "."]`
  (37 read-only tools) and never enables `--allow-unsafe-execution`.
- **Advisory hooks by default**: generated hooks never pass `--strict` and never block commits,
  pushes, or agent turns unless the operator explicitly configures `--strict`.
- **Non-destructive JSON merging**: when `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`,
  `.claude/settings.json`, or `.cursor/hooks.json` already exists, `plug` preserves all unrelated
  servers and settings. If an unrelated `"assertledger"` entry exists, JSON is malformed, or a
  non-AssertLedger `.git/hooks/pre-push` is present, `plug` reports `CONFLICT` and writes nothing.
- **Reversible ownership lock**: `.assertledger/plug.lock.json` stores managed paths and SHA-256
  hashes. `assertledger unplug --write` removes only AssertLedger-owned files and merged entries,
  refusing to clobber user-edited files.

## Native ecosystem bundles

AssertLedger also ships ready-to-install native bundles directly in the repository:

- **Universal Agent Skill (`agentskills.io`)**:
  ```sh
  npx skills add hoklims/assertledger
  ```
  Installs `.agents/skills/assertledger/SKILL.md` with YAML frontmatter and concise instructions for
  AI assistants (prefer `--brief` for non-technical summaries, preserve read-only MCP default, never
  count crashes or timeouts as bug detections).
- **Claude Code Plugin**:
  ```sh
  claude plugin add hoklims/assertledger
  ```
  Bundled in `.claude-plugin/plugin.json` and `hooks/hooks.json`: registers the read-only
  `assertledger mcp --root .` server and a non-blocking `Stop` hook running
  `assertledger hook claude-code`.
- **Antigravity Plugin** (`packaging/antigravity/`):
  Includes `plugin.json`, read-only `mcp_config.json`, `hooks.json`, and
  `skills/assertledger/SKILL.md`. Together with the `com.google.antigravity/ui` `aux_pane`
  entrypoint declared on `assertledger_provider`, Antigravity can open the inline Proof Card
  directly in its side pane.

## Stateless Rust lifecycle hooks (`assertledger hook`)

`assertledger hook <claude-code|cursor|codex|git>` provides fast, stateless, in-memory evidence
replay (~5 ms) for AI harnesses and Git hooks:

```console
assertledger hook claude-code [--root DIR] [--manifest PATH] [--strict] [--lang fr|en]
assertledger hook cursor      [--root DIR] [--manifest PATH] [--strict] [--lang fr|en]
assertledger hook codex       [--root DIR] [--manifest PATH] [--strict] [--lang fr|en]
assertledger hook git         [--root DIR] [--manifest PATH] [--strict] [--lang fr|en]
```

- Reads bounded stdin (up to 1 MiB; empty or non-JSON stdin never crashes; extracts `cwd`,
  `workspace_root`, or `hook_event_name` when JSON is present).
- When `--manifest` is omitted, looks up the local manifest in deterministic order under the root
  directory: `.assertledger/last-manifest.json`, `preuve.json`, `manifest.json`, `proof.json`,
  `assertledger-manifest.json`.
- **Advisory by default**: exits `0` with a concise `--brief` summary even when no manifest is
  present.
- **Opt-in `--strict` mode**: fails closed on missing, invalid, or tampered evidence (`continue: false`
  and exit `2` for `claude-code` and `cursor`; exit `1` for `codex` and `git`), and on intact evidence
  that does not describe the current checkout (`dirty`, `stale`, `unbound`).
- **Turn end is not delivery**: on an explicit `Stop` event, the strict agent hooks still block missing,
  broken, or unverified evidence, but only report intact evidence that is not current. Work in progress
  is uncommitted by nature, so no proof could satisfy that check on every answer. Claude Code and
  Cursor hooks do not repeat an unchanged report. `hook git --strict` enforces it before a push.

### What makes a proof current

A proof is current when it names a commit with the same content as `HEAD` and no tracked file has
changed since. A proof names a commit in two cases:

- `assertledger check` always does.
- `assertledger verify --out .assertledger/last-manifest.json`, in a repository without uncommitted
  tracked changes, runs the campaign on the committed content of `HEAD`, exported from Git, instead of
  the working directory. Ignored and untracked files are not part of it. The proof covers that content;
  its candidate tests come from the request and need not be committed.

In a Git repository, `verify` runs the request as declared, says why on stderr, and leaves the proof
unbound when that is not possible:

- a commit that Git cannot read, uncommitted tracked changes, or a `repository.root` other than the Git
  top level;
- committed files left out by an exclusion (`.assertledger/` itself is never part of such a campaign,
  and tests must not live there), `include`, `includeDependencies`, or a `test-closure` snapshot;
- a REFERENCE world or a candidate that changes a committed file;
- the Vitest adapter, which loads installed packages from the working directory: use
  `assertledger check`;
- an adapter option with an absolute path, a URL, or a parent (`..`) segment, or an executable inside the
  working directory;
- a commit that `check` cannot export either (executable files, symbolic links, submodules, size limits);
- a declared REFERENCE provenance too long to carry the commit (1,024 bytes in total).

If the request itself declares a commit that `verify` could not establish, it refuses to run
(`VERIFY_DECLARED_COMMIT_UNVERIFIED`). This applies to `.assertledger/last-manifest.json` only: as for
any manifest, replay does not authenticate a commit written by hand.

Rewriting or committing `.assertledger/last-manifest.json`, `.assertledger/report.html`, or
`.assertledger/.hook-last-state.json` does not invalidate a proof. Any other change to a tracked file
does.

## MCP Apps (`SEP-1865`) inline proof card

`assertledger mcp` advertises MCP `resources` capability and serves `ui://assertledger/proof-card.html`
with MIME type `text/html;profile=mcp-app`. Proof, verdict, and status tools (`assertledger_replay`,
`assertledger_qualification_replay`, `assertledger_doctor`, `assertledger_provider`,
`assertledger_verify`, `assertledger_verify_v3`, `assertledger_check`, `assertledger_qualify`,
`assertledger_doctor_runtime`, and their `testforge_*` aliases) attach
`_meta.ui.resourceUri = "ui://assertledger/proof-card.html"`. Compatible hosts render a
zero-CDN, light/dark-adaptive verdict card with a 1-click **Tamper Test** button and collapsed
technical details directly inside the conversation or side pane.

## Preview first (`connect`, `setup`, `disconnect`)

`connect`, `setup`, and `disconnect` are previews unless `--write` is present. A connection preview
lists every managed path and prints the complete planned contents between explicit delimiters. A
removal preview lists the paths that would be checked. Neither preview changes the repository.

```console
assertledger connect . --client mcp-json
assertledger connect . --client cursor
assertledger connect . --client vscode
assertledger connect . --client codex
assertledger connect . --client claude-code
assertledger disconnect . --client mcp-json
```

Use `--write` only after reviewing the planned paths:

```console
assertledger setup . --client mcp-json --write
assertledger connect . --client cursor --write
assertledger disconnect . --client cursor --write
```

The operation is idempotent. Reinstalling identical artifacts reports `UNCHANGED`; removing an
already absent installation reports `ABSENT`.

## Managed artifacts

| Client (`--client`) | MCP configuration | Packaged skill | Notes |
| --- | --- | --- | --- |
| `mcp-json` | `.mcp.json` | — | Universal `mcpServers` format (Claude Code, Cursor, VS Code, Antigravity) |
| `cursor` | `.cursor/mcp.json` | — | Cursor project-local `mcpServers` format |
| `vscode` | `.vscode/mcp.json` | — | VS Code `servers` format with `"type": "stdio"` |
| `codex` | `.codex/config.toml` | `.agents/skills/assertledger/SKILL.md` | Codex TOML config + packaged skill |
| `claude-code` | `.mcp.json` | `.claude/skills/assertledger/SKILL.md` | Claude Code `.mcp.json` + packaged skill |
| `mcp` | *(stdout only)* | — | Prints a generic JSON stdio descriptor without writing files |

For clients that include the packaged skill (`codex` and `claude-code`), the skill is copied
byte-for-byte from the versioned `integrations/skill/SKILL.md` bundled in AssertLedger, including
its frontmatter.

Every generated configuration invokes the native `assertledger` binary (overrideable via
`ASSERTLEDGER_BIN`) with `mcp --root <canonical-repository-root>`. The default server is strictly
**read-only (37 tools)**; execution tools (**48 tools**) are never enabled by `connect` or `setup`
and require an explicit operator opt-in (`--allow-unsafe-execution`). Installing a connection does
not authorize candidate execution, trust the repository, or reload the client; those remain
explicit operator actions.

AssertLedger creates a managed file only when it is absent. If any target already contains different
content, the complete operation reports `CONFLICT` before writing anything. Linked paths,
directories in place of files, and other non-regular targets are refused.

`disconnect --write` removes only files that still match the exact bytes shipped or generated by the
current AssertLedger installation. If a person or another tool changed a managed file, the complete
removal reports `CONFLICT` and leaves every artifact in place. Directories are never removed.

## Quick CLI and deeplink shortcuts

When you prefer installing via a client CLI or IDE deeplink rather than writing a project file,
each read-only shortcut below launches `assertledger mcp --root .`:

- **Claude Code CLI**:
  ```sh
  claude mcp add assertledger -- assertledger mcp --root .
  ```
- **Cursor deeplink**:
  `cursor://anysphere.cursor-deeplink/mcp/install?name=assertledger&config=eyJjb21tYW5kIjoiYXNzZXJ0bGVkZ2VyIiwiYXJncyI6WyJtY3AiLCItLXJvb3QiLCIuIl19`
- **VS Code deeplink**:
  `vscode:mcp/install?%7B%22name%22%3A%22assertledger%22%2C%22command%22%3A%22assertledger%22%2C%22args%22%3A%5B%22mcp%22%2C%22--root%22%2C%22.%22%5D%7D`

## Generic MCP descriptor

Other MCP clients can request a transport descriptor without writing any repository files:

```console
assertledger connect . --client mcp
```

The command prints a JSON object with `transport`, `command`, `args`, and `cwd`. Copy the fields
into the client-specific configuration after checking that client's documentation.
