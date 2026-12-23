#!/usr/bin/env bash
# Doorgoose CLI & Read-Only Linux VM / Workstation Agent Installer (Apache-2.0)
# Verifies SHA-256 checksums against SHA256SUMS.txt before extracting/installing.
# Never collects secrets, env vars, or source code.
set -euo pipefail

VERSION="${DOORGOOSE_VERSION:-v0.9.1}"
REPO="${DOORGOOSE_RELEASE_REPO:-${DOORGOOSE_SDK_REPO:-doorgoose/doorgoose-sdk}}"
API_URL="${DOORGOOSE_API_URL:-https://app.doorgoose.com}"
WORKSPACE="${DOORGOOSE_WORKSPACE:-}"
TOKEN="${DOORGOOSE_API_KEY:-}"
MODE="${DOORGOOSE_HOST_MODE:-auto}"
HOST_LABEL="${DOORGOOSE_HOST_LABEL:-}"
INSTALL_DIR="${DOORGOOSE_INSTALL_DIR:-/usr/local/bin}"
SETUP_SYSTEMD="false"
UNINSTALL="false"

usage() {
  cat << 'EOF'
Usage: install-doorgoose.sh [options]
  --workspace <slug>       Workspace slug to enroll into
  --token <dg_api_...>     Least-privilege fleet-scoped API key (or set DOORGOOSE_API_KEY)
  --api-url <url>          Control plane URL (default: https://app.doorgoose.com)
  --repo <owner/repo>      GitHub release repository (default: doorgoose/doorgoose-sdk, or DOORGOOSE_RELEASE_REPO)
  --install-dir <dir>      Target binary install directory (default: /usr/local/bin or ~/.local/bin)
  --mode <auto|server|workstation>  Host discovery mode (default: auto)
  --host-label <name>      Optional host display name override
  --systemd                Install low-impact 5-minute systemd timer on Linux
  --version <tag>          Release tag (default: v0.9.1)
  --uninstall              Stop systemd timer and remove installed binary/config
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --workspace) WORKSPACE="${2:-}"; shift 2 ;;
    --token) TOKEN="${2:-}"; shift 2 ;;
    --api-url) API_URL="${2:-}"; shift 2 ;;
    --repo) REPO="${2:-}"; shift 2 ;;
    --install-dir) INSTALL_DIR="${2:-}"; shift 2 ;;
    --mode) MODE="${2:-auto}"; shift 2 ;;
    --host-label) HOST_LABEL="${2:-}"; shift 2 ;;
    --version) VERSION="${2:-v0.9.1}"; shift 2 ;;
    --systemd) SETUP_SYSTEMD="true"; shift ;;
    --uninstall) UNINSTALL="true"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ "$UNINSTALL" == "true" ]]; then
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now doorgoose-agent.timer 2>/dev/null || true
    systemctl stop doorgoose-agent.service 2>/dev/null || true
    rm -f /etc/systemd/system/doorgoose-agent.service /etc/systemd/system/doorgoose-agent.timer
    systemctl daemon-reload 2>/dev/null || true
  fi
  rm -f "${INSTALL_DIR}/doorgoose"
  rm -rf /etc/doorgoose /var/lib/doorgoose
  echo "Doorgoose agent uninstalled cleanly."
  exit 0
fi

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$OS" in
  linux|darwin) ;;
  *) echo "Unsupported OS: $OS (supported: linux, darwin)" >&2; exit 1 ;;
esac
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *) echo "Unsupported architecture: $ARCH (supported: amd64, arm64)" >&2; exit 1 ;;
esac

CLEAN_VERSION="${VERSION#v}"
ARCHIVE_NAME="doorgoose_${CLEAN_VERSION}_${OS}_${ARCH}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading Doorgoose ${VERSION} (${OS}/${ARCH}) from ${REPO}..."
curl -fsSL "${BASE_URL}/${ARCHIVE_NAME}" -o "${TMP_DIR}/${ARCHIVE_NAME}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

EXPECTED_SHA="$(awk -v f="${ARCHIVE_NAME}" '{ sub(/^\*/, "", $2); if ($2 == f) { print $1; exit } }' "${TMP_DIR}/SHA256SUMS.txt")"
if [[ -z "$EXPECTED_SHA" ]]; then
  echo "Error: checksum entry for ${ARCHIVE_NAME} not found in SHA256SUMS.txt" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ARCHIVE_NAME}" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE_NAME}" | awk '{ print $1 }')"
else
  echo "Error: sha256sum or shasum is required to verify archive integrity" >&2
  exit 1
fi

if [[ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]]; then
  echo "Error: SHA-256 mismatch for ${ARCHIVE_NAME} (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})" >&2
  exit 1
fi
echo "Verified SHA-256 (${ACTUAL_SHA:0:16}...) against SHA256SUMS.txt."

mkdir -p "${TMP_DIR}/extract"
tar -xzf "${TMP_DIR}/${ARCHIVE_NAME}" -C "${TMP_DIR}/extract"
if [[ ! -f "${TMP_DIR}/extract/doorgoose" ]]; then
  echo "Error: archive ${ARCHIVE_NAME} did not contain expected doorgoose binary" >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR" 2>/dev/null || true
if [[ ! -w "$INSTALL_DIR" ]]; then
  INSTALL_DIR="${HOME}/.local/bin"
  mkdir -p "$INSTALL_DIR"
fi
install -m 0755 "${TMP_DIR}/extract/doorgoose" "${INSTALL_DIR}/doorgoose"
echo "Installed ${INSTALL_DIR}/doorgoose ($("${INSTALL_DIR}/doorgoose" version))"
echo "Before your first scan, get the scanners with: ${INSTALL_DIR}/doorgoose setup"

if [[ -z "$WORKSPACE" || -z "$TOKEN" ]]; then
  echo "Binary installed. Enroll any host with:"
  echo "  DOORGOOSE_API_KEY=<fleet-key> ${INSTALL_DIR}/doorgoose daemon --once --workspace <slug>"
  exit 0
fi

STATE_HOME="$HOME"
if [[ "$SETUP_SYSTEMD" == "true" && "$OS" == "linux" && "$(id -u)" -eq 0 ]]; then
  mkdir -p /var/lib/doorgoose /etc/doorgoose
  chmod 0700 /var/lib/doorgoose /etc/doorgoose
  STATE_HOME="/var/lib/doorgoose"
fi

echo "Enrolling host into workspace '${WORKSPACE}' via Ed25519 DPoP..."
EXTRA_ARGS=(--once --workspace "$WORKSPACE" --api-url "$API_URL" --mode "$MODE" --home "$STATE_HOME")
if [[ -n "$HOST_LABEL" ]]; then
  EXTRA_ARGS+=(--host-label "$HOST_LABEL")
fi
DOORGOOSE_API_KEY="$TOKEN" "${INSTALL_DIR}/doorgoose" daemon "${EXTRA_ARGS[@]}"

if [[ "$SETUP_SYSTEMD" == "true" ]]; then
  if [[ "$OS" != "linux" ]] || ! command -v systemctl >/dev/null 2>&1; then
    echo "Warning: --systemd requires Linux with systemd; skipped timer installation." >&2
    exit 0
  fi
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "Warning: --systemd requires root privileges; re-run with sudo to install timer." >&2
    exit 1
  fi

  umask 077
  cat > /etc/doorgoose/agent.env << EOF
DOORGOOSE_API_URL=${API_URL}
DOORGOOSE_WORKSPACE=${WORKSPACE}
DOORGOOSE_API_KEY=${TOKEN}
DOORGOOSE_HOST_MODE=${MODE}
DOORGOOSE_HOST_LABEL=${HOST_LABEL}
EOF
  chmod 0600 /etc/doorgoose/agent.env

  cat > /etc/systemd/system/doorgoose-agent.service << EOF
[Unit]
Description=Doorgoose Read-Only Host & Container Posture Heartbeat (Privacy Pact)
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=oneshot
EnvironmentFile=/etc/doorgoose/agent.env
ExecStart=${INSTALL_DIR}/doorgoose daemon --once --home /var/lib/doorgoose
Nice=19
IOSchedulingClass=idle
CPUQuota=10%
MemoryMax=128M
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=read-only
EOF

  cat > /etc/systemd/system/doorgoose-agent.timer << 'EOF'
[Unit]
Description=Run Doorgoose Read-Only Host Heartbeat every 5 minutes

[Timer]
OnBootSec=1min
OnActiveSec=5min
OnUnitActiveSec=5min
RandomizedDelaySec=20s
Persistent=true

[Install]
WantedBy=timers.target
EOF

  systemctl daemon-reload
  systemctl enable --now doorgoose-agent.timer
  systemctl restart doorgoose-agent.timer
  echo "Enabled doorgoose-agent.timer (5-minute read-only heartbeats, capped at 128M RAM / 10% CPU)."
fi
