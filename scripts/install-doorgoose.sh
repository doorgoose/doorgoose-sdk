#!/usr/bin/env bash
# Doorgoose CLI & Read-Only Linux VM / Workstation Agent Installer (Apache-2.0)
# Checks the signature of SHA256SUMS.txt, then the version and the checksum, before installing.
# Run the same command again to update.
# Never collects secrets, env vars, or source code.

# Everything is inside main, so a download that is cut short runs nothing.
main() {
set -euo pipefail

# The keys that may sign a release. A second block can be added here to replace a key later.
# Must equal scripts/release-key.pub.
RELEASE_KEYS="$(cat << 'KEYS'
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEABCl2bzREeYa4Xi/8pgrJgVdCNKF
aj3ixpXmBgfZircPcpwikBqqLQEaKOoXTAq49JUg+HNdAGgc6n7OzsXv8w==
-----END PUBLIC KEY-----
KEYS
)"
RELEASE_HOST="https://github.com"
ENV_FILE="/etc/doorgoose/agent.env"
STATE_DIR="/var/lib/doorgoose"
SERVICE_FILE="/etc/systemd/system/doorgoose-agent.service"
TIMER_FILE="/etc/systemd/system/doorgoose-agent.timer"
WATCH_FILE="/etc/systemd/system/doorgoose-watch.service"

# Empty means the newest release.
VERSION="${DOORGOOSE_VERSION:-}"
REPO="${DOORGOOSE_RELEASE_REPO:-${DOORGOOSE_SDK_REPO:-doorgoose/doorgoose-sdk}}"
API_URL="${DOORGOOSE_API_URL:-}"
WORKSPACE="${DOORGOOSE_WORKSPACE:-}"
TOKEN="${DOORGOOSE_API_KEY:-}"
MODE="${DOORGOOSE_HOST_MODE:-}"
HOST_LABEL="${DOORGOOSE_HOST_LABEL:-}"
INSTALL_DIR="${DOORGOOSE_INSTALL_DIR:-}"
SETUP_SYSTEMD="false"
UNINSTALL="false"
WATCH="false"

usage() {
  cat << 'EOF'
Usage: install-doorgoose.sh [options]
  --workspace <slug>       Workspace slug to enroll into
  --token <dg_api_...>     Least-privilege fleet-scoped API key (or set DOORGOOSE_API_KEY)
  --api-url <url>          Control plane URL (default: https://app.doorgoose.com)
  --repo <owner/repo>      GitHub release repository (default: doorgoose/doorgoose-sdk, or DOORGOOSE_RELEASE_REPO)
  --install-dir <dir>      Target binary install directory (default: where it is installed, else /usr/local/bin or ~/.local/bin)
  --mode <auto|server|workstation>  Host discovery mode (default: auto)
  --host-label <name>      Optional host display name override
  --systemd                Install low-impact 5-minute systemd timer on Linux
  --version <tag>          Release tag (default: the newest release)
  --watch                  Also run the live sensor all the time (needs --systemd and --mode server, 64M RAM / 5% CPU)
  --no-watch               Switch the live sensor off and remove its service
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
    --mode) MODE="${2:-}"; shift 2 ;;
    --host-label) HOST_LABEL="${2:-}"; shift 2 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    --systemd) SETUP_SYSTEMD="true"; shift ;;
    --watch) WATCH="true"; shift ;;
    --no-watch) WATCH="off"; shift ;;
    --uninstall) UNINSTALL="true"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

# Without root a system install can't be updated, and a second copy must not appear beside it.
if [[ "$(uname -s)" == "Linux" && "$(id -u)" -ne 0 && ( -e "$ENV_FILE" || -e "${SERVICE_FILE%.service}.timer" ) ]]; then
  echo "Doorgoose is installed for the whole system on this machine, so run the same command with sudo." >&2
  exit 1
fi

# An existing server keeps its program where its service starts it.
SERVICE_DIR=""
if [[ -f "$SERVICE_FILE" ]]; then
  SERVICE_DIR="$(sed -n 's|^ExecStart=\(.*\)/doorgoose daemon .*|\1|p' "$SERVICE_FILE")"
fi
SERVICE_DIR="${SERVICE_DIR:-/usr/local/bin}"
INSTALL_DIR="${INSTALL_DIR:-$SERVICE_DIR}"

# Other settings of this server, such as a proxy, apply to what is sent too.
load_settings() {
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ "$line" =~ ^[A-Za-z_][A-Za-z0-9_]*= ]]; then export "${line?}"; fi
  done < "$ENV_FILE"
}

# The timer and the service of the 5 minute check, and the service of the live sensor.
write_check_units() (
  umask 077
  cat > "$SERVICE_FILE" << EOF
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
ProtectSystem=strict
ReadWritePaths=/var/lib/doorgoose -/run/xtables.lock
# iptables needs a lock file to list the rules, and /run is read-only here. Versions before 1.8.6 know only
# the file in /run, which is there once rules were set.
Environment=XTABLES_LOCKFILE=/tmp/xtables.lock
EOF

  cat > "$TIMER_FILE" << 'EOF'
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
)
write_watch_unit() (
  umask 077
  cat > "$WATCH_FILE" << EOF
[Unit]
Description=Doorgoose live sensor (read-only)
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=/etc/doorgoose/agent.env
ExecStart=${INSTALL_DIR}/doorgoose watch --home /var/lib/doorgoose
Restart=always
RestartSec=10
CPUQuota=5%
MemoryMax=64M
NoNewPrivileges=true
ProtectHome=read-only
ProtectSystem=strict
CapabilityBoundingSet=CAP_NET_ADMIN CAP_SYS_ADMIN CAP_DAC_READ_SEARCH CAP_SYS_PTRACE

[Install]
WantedBy=multi-user.target
EOF
)

# Up when it is still active and was not started again after at least 10 of 30 seconds.
watch_is_up() {
  local second state restarts
  for second in {1..30}; do
    sleep 1
    state="$(systemctl show -p ActiveState --value doorgoose-watch.service)"
    restarts="$(systemctl show -p NRestarts --value doorgoose-watch.service)"
    [[ "$state" != "failed" && "${restarts:-0}" == "0" ]] || return 1
    if (( second >= 10 )) && [[ "$state" == "active" ]]; then return 0; fi
  done
  return 1
}

# Doorgoose is told before the live sensor goes, or it would raise an alarm about it.
stop_watch() {
  [[ -f "$WATCH_FILE" ]] || return 0
  systemctl disable --now doorgoose-watch.service 2>/dev/null || true
  if ! (load_settings && "${INSTALL_DIR}/doorgoose" watch --stopping --home "$STATE_DIR" </dev/null >/dev/null 2>&1); then
    echo "Doorgoose could not be told that the live sensor stops, so it may raise one alert about it."
  fi
  rm -f "$WATCH_FILE"
  systemctl daemon-reload 2>/dev/null || true
}

if [[ "$UNINSTALL" == "true" ]]; then
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now doorgoose-agent.timer 2>/dev/null || true
    systemctl stop doorgoose-agent.service 2>/dev/null || true
    stop_watch
    rm -f /etc/systemd/system/doorgoose-agent.service /etc/systemd/system/doorgoose-agent.timer
    # systemd keeps the time of the last run here.
    rm -f /var/lib/systemd/timers/stamp-doorgoose-agent.timer
    systemctl daemon-reload 2>/dev/null || true
  fi
  rm -f "${INSTALL_DIR}/doorgoose" "${INSTALL_DIR}/doorgoose.previous" "${INSTALL_DIR}/doorgoose.new"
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

fail() {
  echo "Error: $1" >&2
  echo "Nothing was changed." >&2
  exit 1
}

if ! command -v openssl >/dev/null 2>&1; then
  fail "openssl is needed to check the release signature. Install the package openssl (apt-get install openssl, or dnf install openssl) and run this again."
fi

TMP_DIR="$(mktemp -d)"
NEW_FILE=""
FIRST_UNITS="false"
remove_first_units() {
  [[ "$FIRST_UNITS" == "true" ]] || return 0
  systemctl disable doorgoose-agent.timer doorgoose-watch.service >/dev/null 2>&1 || true
  rm -f "$SERVICE_FILE" "$TIMER_FILE" "$WATCH_FILE"
  systemctl daemon-reload 2>/dev/null || true
}
INSTALLING="/run/doorgoose/installing"
trap 'rm -rf "$TMP_DIR"; remove_first_units; if [[ -n "$NEW_FILE" ]]; then rm -f "$NEW_FILE"; fi
  if [[ "$(cat "$INSTALLING" 2>/dev/null)" == "$$" ]]; then rm -f "$INSTALLING"; fi' EXIT

# systemd starts the first timed check, so that check doesn't see this installer among its parents. This
# file lets it leave out the install command.
if [[ "$OS" == "linux" && "$(id -u)" -eq 0 ]]; then
  { install -d -m 0755 "${INSTALLING%/*}" && rm -f "$INSTALLING" && echo "$$" > "$INSTALLING" &&
    chmod 0644 "$INSTALLING"; } 2>/dev/null || true
fi

VERSION="${VERSION#v}"
if [[ -n "$VERSION" ]]; then
  SUMS_URL="${RELEASE_HOST}/${REPO}/releases/download/v${VERSION}"
else
  SUMS_URL="${RELEASE_HOST}/${REPO}/releases/latest/download"
fi
curl -fsSL "${SUMS_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt" ||
  fail "could not download SHA256SUMS.txt from ${SUMS_URL}. Check the version and the network, then run this again."
curl -fsSL "${SUMS_URL}/SHA256SUMS.txt.sig" -o "${TMP_DIR}/SHA256SUMS.txt.sig" ||
  fail "could not download the release signature. Releases up to 0.9.3 were not signed, so this installer refuses them. Choose a newer version, or run this again if the network failed."

printf '%s\n' "$RELEASE_KEYS" | awk -v dir="$TMP_DIR" '/BEGIN PUBLIC KEY/ { n++ } n { print > (dir "/key" n ".pem") }'
SIGNED="false"
for key in "$TMP_DIR"/key*.pem; do
  if openssl dgst -sha256 -verify "$key" -signature "${TMP_DIR}/SHA256SUMS.txt.sig" "${TMP_DIR}/SHA256SUMS.txt" >/dev/null 2>&1; then
    SIGNED="true"
  fi
done
[[ "$SIGNED" == "true" ]] ||
  fail "the release signature is wrong, so these files may not be from Doorgoose. Do not install them. Tell Doorgoose support which address you used."

SIGNED_VERSION="$(sed -n 's/^# doorgoose-version \([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)$/\1/p' "${TMP_DIR}/SHA256SUMS.txt")"
[[ -n "$SIGNED_VERSION" ]] || fail "the signed checksum list names no version."
if [[ -n "$VERSION" && "$VERSION" != "$SIGNED_VERSION" ]]; then
  fail "you asked for ${VERSION}, but the signed files are version ${SIGNED_VERSION}."
fi

# Without --version, never go back to an older release.
if [[ -z "$VERSION" && -x "${INSTALL_DIR}/doorgoose" ]]; then
  INSTALLED="$("${INSTALL_DIR}/doorgoose" version </dev/null 2>/dev/null | awk '{ sub(/-.*/, "", $2); print $2 }' || true)"
  if [[ "$INSTALLED" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    IFS=. read -r a1 a2 a3 <<< "$INSTALLED"
    IFS=. read -r b1 b2 b3 <<< "$SIGNED_VERSION"
    if (( 10#$b1 < 10#$a1 || (10#$b1 == 10#$a1 && (10#$b2 < 10#$a2 || (10#$b2 == 10#$a2 && 10#$b3 < 10#$a3))) )); then
      fail "the newest release offered is ${SIGNED_VERSION}, older than the installed ${INSTALLED}. To go back on purpose, add --version v${SIGNED_VERSION}."
    fi
  fi
fi

CLEAN_VERSION="$SIGNED_VERSION"
ARCHIVE_NAME="doorgoose_${CLEAN_VERSION}_${OS}_${ARCH}.tar.gz"
BASE_URL="${RELEASE_HOST}/${REPO}/releases/download/v${CLEAN_VERSION}"

echo "Downloading Doorgoose v${CLEAN_VERSION} (${OS}/${ARCH}) from ${REPO}..."
curl -fsSL "${BASE_URL}/${ARCHIVE_NAME}" -o "${TMP_DIR}/${ARCHIVE_NAME}" ||
  fail "could not download ${ARCHIVE_NAME}. Run this again."

EXPECTED_SHA="$(awk -v f="${ARCHIVE_NAME}" '{ sub(/^\*/, "", $2); if ($2 == f) { print $1; exit } }' "${TMP_DIR}/SHA256SUMS.txt")"
[[ -n "$EXPECTED_SHA" ]] || fail "checksum entry for ${ARCHIVE_NAME} not found in SHA256SUMS.txt."

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ARCHIVE_NAME}" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE_NAME}" | awk '{ print $1 }')"
else
  fail "sha256sum or shasum is required to verify the download."
fi

[[ "$ACTUAL_SHA" == "$EXPECTED_SHA" ]] ||
  fail "SHA-256 mismatch for ${ARCHIVE_NAME}. The download is damaged or was changed. Run this again, and tell Doorgoose support if it repeats."
echo "Verified the release signature and SHA-256 (${ACTUAL_SHA:0:16}...)."

mkdir -p "${TMP_DIR}/extract"
tar -xzf "${TMP_DIR}/${ARCHIVE_NAME}" -C "${TMP_DIR}/extract"
[[ -f "${TMP_DIR}/extract/doorgoose" ]] || fail "archive ${ARCHIVE_NAME} did not contain the doorgoose program."

mkdir -p "$INSTALL_DIR" 2>/dev/null || true
if [[ ! -w "$INSTALL_DIR" ]]; then
  INSTALL_DIR="${HOME}/.local/bin"
  mkdir -p "$INSTALL_DIR"
fi

# Only a call with a key may change a server's settings, service or timer. Without one, a server that
# already reports gets the new program, and a copy put in another folder leaves the server alone.
KEYED="false"
if [[ -n "$TOKEN" ]]; then KEYED="true"; else SETUP_SYSTEMD="false"; fi
EXISTING="false"
STATE_HOME="$HOME"
if [[ "$OS" == "linux" && "$(id -u)" -eq 0 && -f "$ENV_FILE" ]] &&
  [[ "$KEYED" == "true" || "${INSTALL_DIR%/}" == "$SERVICE_DIR" ]]; then
  EXISTING="true"
  STATE_HOME="$STATE_DIR"
  if [[ "$KEYED" != "true" ]]; then
    WORKSPACE="" API_URL="" MODE="" HOST_LABEL=""
  fi
fi
saved() {
  if [[ "$EXISTING" == "true" ]]; then
    sed -n "s/^$1=//p" "$ENV_FILE" | tail -n 1
  fi
}
WORKSPACE="${WORKSPACE:-$(saved DOORGOOSE_WORKSPACE)}"
TOKEN="${TOKEN:-$(saved DOORGOOSE_API_KEY)}"
API_URL="${API_URL:-$(saved DOORGOOSE_API_URL)}"
API_URL="${API_URL:-https://app.doorgoose.com}"
MODE="${MODE:-$(saved DOORGOOSE_HOST_MODE)}"
MODE="${MODE:-auto}"
HOST_LABEL="${HOST_LABEL:-$(saved DOORGOOSE_HOST_LABEL)}"
# A new server needs --systemd and --mode server. One that is set up already needs only --watch.
if [[ "$WATCH" == "true" ]] && ! { [[ "$OS" == "linux" && "$(id -u)" -eq 0 ]] && command -v systemctl >/dev/null 2>&1 &&
  { [[ "$SETUP_SYSTEMD" == "true" && "$MODE" == "server" ]] ||
    [[ "$EXISTING" == "true" && -f "$SERVICE_FILE" && "$MODE" != "workstation" ]]; }; }; then
  fail "--watch needs a server that is already set up, or a key with --systemd and --mode server, as root on Linux with systemd."
fi
if [[ "$SETUP_SYSTEMD" == "true" && "$OS" == "linux" && "$(id -u)" -eq 0 ]]; then
  mkdir -p "$STATE_DIR" /etc/doorgoose
  chmod 0700 "$STATE_DIR" /etc/doorgoose
  STATE_HOME="$STATE_DIR"
fi

# The new program goes beside the old one and reports from there, so a failure leaves the old one running.
NEW_FILE="${INSTALL_DIR}/doorgoose.new"
install -m 0755 "${TMP_DIR}/extract/doorgoose" "$NEW_FILE"
NEW_LINE="$("$NEW_FILE" version </dev/null)" || fail "the new program does not start on this machine."

# The first report becomes the server's known good state. On a new server Doorgoose's own timer and service
# are put in place before it, or the next report would call them a change. They start after it, and go
# again if it fails.
if [[ "$SETUP_SYSTEMD" == "true" && "$OS" == "linux" && "$(id -u)" -eq 0 && ! -e "$SERVICE_FILE" && ! -e "$TIMER_FILE" && ! -e "$WATCH_FILE" ]] &&
  command -v systemctl >/dev/null 2>&1; then
  FIRST_UNITS="true"
  write_check_units
  if [[ "$WATCH" == "true" ]]; then write_watch_unit; fi
  systemctl daemon-reload
  systemctl enable doorgoose-agent.timer
  if [[ "$WATCH" == "true" ]]; then systemctl enable doorgoose-watch.service; fi
fi

if [[ -n "$WORKSPACE" && -n "$TOKEN" ]]; then
  echo "Reporting to workspace '${WORKSPACE}' with the new version..."
  EXTRA_ARGS=(--once --workspace "$WORKSPACE" --api-url "$API_URL" --mode "$MODE" --home "$STATE_HOME")
  if [[ -n "$HOST_LABEL" ]]; then
    EXTRA_ARGS+=(--host-label "$HOST_LABEL")
  fi
  (
    if [[ "$EXISTING" == "true" ]]; then load_settings; fi
    DOORGOOSE_API_KEY="$TOKEN" "$NEW_FILE" daemon "${EXTRA_ARGS[@]}" </dev/null
  ) || fail "the new version could not report to ${API_URL}. Fix what is shown above and run this again."
fi
FIRST_UNITS="false"

if [[ -f "${INSTALL_DIR}/doorgoose" ]]; then
  cp -p "${INSTALL_DIR}/doorgoose" "${INSTALL_DIR}/doorgoose.previous"
fi
mv -f "$NEW_FILE" "${INSTALL_DIR}/doorgoose"
NEW_FILE=""
echo "Installed ${INSTALL_DIR}/doorgoose (${NEW_LINE})"
echo "Before your first scan, get the scanners with: ${INSTALL_DIR}/doorgoose setup"

if [[ -z "$WORKSPACE" || -z "$TOKEN" ]]; then
  echo "Binary installed. Each server or laptop needs its own key. Enroll this one with:"
  echo "  DOORGOOSE_API_KEY=<fleet-key> ${INSTALL_DIR}/doorgoose daemon --once --workspace <slug>"
  exit 0
fi

# A new key saves what was given with it. Lines added by hand stay.
if [[ "$EXISTING" == "true" && "$KEYED" == "true" ]]; then
  umask 077
  {
    grep -Ev '^DOORGOOSE_(API_URL|WORKSPACE|API_KEY|HOST_MODE|HOST_LABEL)=' "$ENV_FILE" || true
    printf 'DOORGOOSE_API_URL=%s\nDOORGOOSE_WORKSPACE=%s\nDOORGOOSE_API_KEY=%s\nDOORGOOSE_HOST_MODE=%s\nDOORGOOSE_HOST_LABEL=%s\n' \
      "$API_URL" "$WORKSPACE" "$TOKEN" "$MODE" "$HOST_LABEL"
  } > "${ENV_FILE}.new"
  mv -f "${ENV_FILE}.new" "$ENV_FILE"
fi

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
  if [[ "$EXISTING" != "true" ]]; then
  cat > /etc/doorgoose/agent.env << EOF
DOORGOOSE_API_URL=${API_URL}
DOORGOOSE_WORKSPACE=${WORKSPACE}
DOORGOOSE_API_KEY=${TOKEN}
DOORGOOSE_HOST_MODE=${MODE}
DOORGOOSE_HOST_LABEL=${HOST_LABEL}
EOF
  chmod 0600 /etc/doorgoose/agent.env
  fi

  write_check_units

  systemctl daemon-reload
  systemctl enable --now doorgoose-agent.timer
  systemctl restart doorgoose-agent.timer
  echo "Enabled doorgoose-agent.timer (5-minute read-only heartbeats, capped at 128M RAM / 10% CPU)."
fi

# The live sensor runs only where it was asked for. Its service file keeps that choice for later updates.
if [[ "$WATCH" == "off" ]]; then
  if [[ "$OS" == "linux" && "$(id -u)" -eq 0 ]]; then stop_watch; fi
elif [[ "$OS" == "linux" && "$(id -u)" -eq 0 ]] &&
  [[ "$WATCH" == "true" || ( -f "$WATCH_FILE" && "${INSTALL_DIR%/}" == "$SERVICE_DIR" ) || ( -f "$WATCH_FILE" && "$SETUP_SYSTEMD" == "true" ) ]]; then
  if [[ "$WATCH" == "true" || "$SETUP_SYSTEMD" == "true" ]]; then
    write_watch_unit
  fi
  if systemctl daemon-reload && systemctl enable doorgoose-watch.service && systemctl restart doorgoose-watch.service && watch_is_up; then
    echo "The live sensor is running (capped at 64M RAM / 5% CPU)."
  else
    echo "The live sensor did not start. The 5 minute check goes on working. See why with: journalctl -u doorgoose-watch" >&2
    exit 1
  fi
fi
}

# The braces keep a line cut after "main" from running without its arguments.
{ main "$@"; }
