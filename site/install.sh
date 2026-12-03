#!/bin/sh
# AssertLedger zero-dependency verified installer (Linux x86_64/arm64, macOS arm64)
# Usage:
#   curl -fsSL https://hoklims.github.io/assertledger/install.sh | sh
#   curl -fsSL https://hoklims.github.io/assertledger/install.sh | sh -s -- --version v3.1.0 --dir "$HOME/.local/bin"

set -eu

REPO="hoklims/assertledger"
API_LATEST_URL="https://api.github.com/repos/${REPO}/releases/latest"
RELEASE_DOWNLOAD_BASE="https://github.com/${REPO}/releases/download"

VERSION="${ASSERTLEDGER_VERSION:-}"
INSTALL_DIR="${ASSERTLEDGER_INSTALL_DIR:-${HOME}/.local/bin}"

usage() {
  cat <<'EOF'
AssertLedger Installer

Usage:
  install.sh [--version <vX.Y.Z|latest>] [--dir <install_dir>] [--help]

Options:
  --version <tag>   Release tag to install (default: latest GitHub release, or $ASSERTLEDGER_VERSION)
  --dir <path>      Destination directory (default: $HOME/.local/bin, or $ASSERTLEDGER_INSTALL_DIR)
  -h, --help        Show this help message
EOF
}

fail() {
  printf 'error: %s\n' "$1" >&2
  exit 1
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || fail "--version requires a value"
      VERSION="$2"
      shift 2
      ;;
    --version=*)
      VERSION="${1#*=}"
      shift
      ;;
    --dir)
      [ "$#" -ge 2 ] || fail "--dir requires a value"
      INSTALL_DIR="$2"
      shift 2
      ;;
    --dir=*)
      INSTALL_DIR="${1#*=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      fail "unknown argument: $1 (run with --help for usage)"
      ;;
  esac
done

detect_downloader() {
  if command -v curl >/dev/null 2>&1; then
    printf 'curl'
  elif command -v wget >/dev/null 2>&1; then
    printf 'wget'
  else
    fail "neither curl nor wget was found on PATH; install curl or wget and retry"
  fi
}

fetch_to_file() {
  url="$1"
  dest="$2"
  if [ "${DOWNLOADER}" = "curl" ]; then
    if [ -n "${GITHUB_TOKEN:-}" ] && case "${url}" in https://api.github.com/*) true ;; *) false ;; esac; then
      curl -fsSL -H "Authorization: Bearer ${GITHUB_TOKEN}" -H "Accept: application/vnd.github+json" -o "${dest}" "${url}"
    else
      curl -fsSL -o "${dest}" "${url}"
    fi
  else
    if [ -n "${GITHUB_TOKEN:-}" ] && case "${url}" in https://api.github.com/*) true ;; *) false ;; esac; then
      wget -q --header="Authorization: Bearer ${GITHUB_TOKEN}" --header="Accept: application/vnd.github+json" -O "${dest}" "${url}"
    else
      wget -q -O "${dest}" "${url}"
    fi
  fi
}

detect_target() {
  os="$(uname -s 2>/dev/null || printf 'unknown')"
  arch="$(uname -m 2>/dev/null || printf 'unknown')"

  case "${os}" in
    Linux)
      case "${arch}" in
        x86_64|amd64)
          printf 'x86_64-unknown-linux-gnu'
          ;;
        aarch64|arm64)
          printf 'aarch64-unknown-linux-gnu'
          ;;
        *)
          fail "unsupported Linux architecture '${arch}'. Supported targets: Linux x86_64, Linux aarch64/arm64, macOS arm64. Build from source with: cargo install --git https://github.com/${REPO}.git assertledger"
          ;;
      esac
      ;;
    Darwin)
      case "${arch}" in
        arm64|aarch64)
          printf 'aarch64-apple-darwin'
          ;;
        *)
          fail "unsupported macOS architecture '${arch}'. Prebuilt macOS binaries target Apple Silicon (arm64). On Intel Macs, build from source with: cargo install --git https://github.com/${REPO}.git assertledger"
          ;;
      esac
      ;;
    MINGW*|MSYS*|CYGWIN*)
      fail "Windows detected ('${os}'). Use the PowerShell installer instead: irm https://hoklims.github.io/assertledger/install.ps1 | iex"
      ;;
    *)
      fail "unsupported operating system '${os}' (${arch}). Supported targets: Linux x86_64, Linux aarch64/arm64, macOS arm64."
      ;;
  esac
}

compute_sha256() {
  file_path="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${file_path}" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${file_path}" | awk '{print tolower($1)}'
  else
    fail "mandatory SHA-256 verification requires 'sha256sum' or 'shasum' on PATH; aborting without installing"
  fi
}

resolve_version() {
  requested="$1"
  tmp_json="$2"
  if [ -z "${requested}" ] || [ "${requested}" = "latest" ]; then
    fetch_to_file "${API_LATEST_URL}" "${tmp_json}" \
      || fail "failed to query latest release from ${API_LATEST_URL} (pass --version vX.Y.Z to pin a release)"
    tag="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${tmp_json}" | head -n 1)"
    [ -n "${tag}" ] || fail "could not determine latest release tag from GitHub API response"
    printf '%s' "${tag}"
  else
    case "${requested}" in
      v*) printf '%s' "${requested}" ;;
      *)  printf 'v%s' "${requested}" ;;
    esac
  fi
}

DOWNLOADER="$(detect_downloader)"
TARGET="$(detect_target)"
command -v tar >/dev/null 2>&1 || fail "'tar' is required to extract the release archive"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/assertledger-install.XXXXXX")"
cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT INT TERM HUP

TAG="$(resolve_version "${VERSION}" "${TMP_DIR}/release.json")"
ARCHIVE_BASE="assertledger-${TAG}-${TARGET}"
ARCHIVE_NAME="${ARCHIVE_BASE}.tar.gz"
ARCHIVE_URL="${RELEASE_DOWNLOAD_BASE}/${TAG}/${ARCHIVE_NAME}"
CHECKSUMS_URL="${RELEASE_DOWNLOAD_BASE}/${TAG}/SHA256SUMS.txt"

printf 'Installing AssertLedger %s (%s)...\n' "${TAG}" "${TARGET}"
printf '  Downloading %s\n' "${ARCHIVE_NAME}"
fetch_to_file "${ARCHIVE_URL}" "${TMP_DIR}/${ARCHIVE_NAME}" \
  || fail "failed to download ${ARCHIVE_URL}"

printf '  Downloading SHA256SUMS.txt\n'
fetch_to_file "${CHECKSUMS_URL}" "${TMP_DIR}/SHA256SUMS.txt" \
  || fail "failed to download ${CHECKSUMS_URL}; refusing to install unverified binary"

EXPECTED_SHA="$(awk -v name="${ARCHIVE_NAME}" '
  {
    f = $2
    sub(/^\*/, "", f)
    if (f == name) {
      print tolower($1)
      exit
    }
  }
' "${TMP_DIR}/SHA256SUMS.txt")"

[ -n "${EXPECTED_SHA}" ] || fail "checksum entry for ${ARCHIVE_NAME} not found in SHA256SUMS.txt; aborting"

ACTUAL_SHA="$(compute_sha256 "${TMP_DIR}/${ARCHIVE_NAME}")"
if [ "${ACTUAL_SHA}" != "${EXPECTED_SHA}" ]; then
  printf 'error: SHA-256 verification failed for %s\n' "${ARCHIVE_NAME}" >&2
  printf '  expected: %s\n' "${EXPECTED_SHA}" >&2
  printf '  actual:   %s\n' "${ACTUAL_SHA}" >&2
  exit 1
fi
printf '  Verified SHA-256: %s\n' "${ACTUAL_SHA}"

EXTRACT_DIR="${TMP_DIR}/extract"
mkdir -p "${EXTRACT_DIR}"
tar -xzf "${TMP_DIR}/${ARCHIVE_NAME}" -C "${EXTRACT_DIR}"

if [ -f "${EXTRACT_DIR}/${ARCHIVE_BASE}/assertledger" ]; then
  SRC_BIN="${EXTRACT_DIR}/${ARCHIVE_BASE}/assertledger"
elif [ -f "${EXTRACT_DIR}/assertledger" ]; then
  SRC_BIN="${EXTRACT_DIR}/assertledger"
else
  fail "archive ${ARCHIVE_NAME} did not contain an 'assertledger' binary"
fi

mkdir -p "${INSTALL_DIR}"
STAGE_BIN="${INSTALL_DIR}/.assertledger.tmp.$$"
cp "${SRC_BIN}" "${STAGE_BIN}"
chmod 755 "${STAGE_BIN}"
mv -f "${STAGE_BIN}" "${INSTALL_DIR}/assertledger"
ln -sf "assertledger" "${INSTALL_DIR}/testforge"

INSTALLED_VERSION="$("${INSTALL_DIR}/assertledger" version 2>/dev/null || true)"
printf '\nInstalled successfully:\n'
printf '  binary:  %s/assertledger\n' "${INSTALL_DIR}"
printf '  alias:   %s/testforge -> assertledger\n' "${INSTALL_DIR}"
if [ -n "${INSTALLED_VERSION}" ]; then
  printf '  version: %s\n' "${INSTALLED_VERSION}"
fi

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*)
    ;;
  *)
    printf '\nNote: %s is not currently on your PATH.\n' "${INSTALL_DIR}"
    printf 'Add it to your shell profile:\n'
    printf '  export PATH="%s:$PATH"\n' "${INSTALL_DIR}"
    ;;
esac

printf '\nNext steps:\n'
printf '  assertledger demo --allow-unsafe-execution\n'
printf '  assertledger doctor .\n'
