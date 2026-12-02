#!/usr/bin/env bash
# Interactive cutover guide for AssertLedger pure-Rust binary (`feat/rust-anything-migration`).
# Keeps the original TypeScript implementation in place until you explicitly choose to retire it.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${REPO_ROOT}/rust/target/release/assertledger"
if [[ -f "${BIN}.exe" ]] || [[ "${OS:-}" == "Windows_NT" ]]; then
  BIN="${BIN}.exe"
fi

pause() {
  echo ""
  read -r -p "Press Enter to continue (Ctrl+C to stop safely; original TS stays intact)..."
}

echo "=== AssertLedger Rust Cutover Checklist ==="
echo "Repository: ${REPO_ROOT}"
echo "Binary:     ${BIN}"
echo ""

echo "[Step 1/5] Verify standalone release binary exists and answers version/provider"
pause
if [[ ! -x "${BIN}" ]]; then
  echo "Building release binary..."
  cargo build --manifest-path "${REPO_ROOT}/rust/Cargo.toml" --release --bin assertledger
fi
"${BIN}" version
"${BIN}" provider | head -c 200; echo ""

echo ""
echo "[Step 2/5] Replay all 543 recorded CLI cases against the pure-Rust binary"
pause
rust-anything app replay "${REPO_ROOT}" --build "${BIN}"

echo ""
echo "[Step 3/5] Check upstream drift (original TS vs recorded cases vs Rust binary)"
pause
rust-anything app drift "${REPO_ROOT}" --build "${BIN}" || echo "Note: review rust/app-cases/drift-report.md before proceeding."

echo ""
echo "[Step 4/5] Install binary alongside Node (rollback = point PATH/alias back to dist/cli.js)"
echo "  - Copy ${BIN} to your bin directory as 'assertledger' (and legacy alias 'testforge')."
echo "  - Update MCP client configs (.codex/config.toml, Claude Code) to launch '${BIN} mcp --root <repo>'."
echo "  - Or set ASSERTLEDGER_BIN=${BIN} when running 'assertledger connect' / 'assertledger setup'."
echo "  - To roll back at any time, revert the binary/MCP command back to 'node ${REPO_ROOT}/dist/cli.js'."
pause

echo ""
echo "[Step 5/5] Optional post-cutover actions (manual / explicit approval only)"
echo "  - Switch connect/setup default MCP entry from dist/cli.js to current_exe() (ADR-010)."
echo "  - Commit & push branch 'feat/rust-anything-migration' and enable .github/workflows/rust-verify.yml."
echo "  - Only retire original TS sources once you are 100% confident in production usage."
echo "Done."
