#!/usr/bin/env bash
#
# Installs the Squid Admin panel as an UNPRIVILEGED systemd service.
#
# The panel runs as its own user (default: squidadmin), never as root. It gets
# exactly what it needs and nothing more:
#   * write access to a few squid files (squid.conf, the block list, the passwd file)
#   * read access to squid's access log (via squid's group)
#   * a sudoers rule for the handful of fixed `systemctl ... squid` commands
#
# Usage:
#   sudo ./deploy/install.sh [options]
#   sudo ./deploy/install.sh --uninstall
#
# Options:
#   --bin PATH        prebuilt binary from scripts/build.sh (default: build it here, which
#                     needs Go and Node.js; the server itself needs neither with --bin)
#   --prefix DIR      install directory                       (default /opt/squidadmin)
#   --user NAME       service account                         (default squidadmin)
#   --port N          port the panel listens on               (default 8080)
#   --origin URL      extra browser origin(s) allowed to call the API, comma separated.
#                     The panel serves its own interface, so the address you open it at
#                     is always allowed; this is only for a separate frontend server
#                                                              (default http://localhost:5173)
#   --no-tls          serve plain HTTP (behind your own reverse proxy). By default a new
#                     install serves HTTPS with a self-signed certificate the panel makes
#   --tls             turn on HTTPS (self-signed) in an EXISTING install whose env file
#                     has no TLS_MODE yet (the env file is otherwise never changed)
#   --force           install even if the pre-install check (preflight) finds a blocker
#   --service NAME    systemd unit name of squid              (default squid)
#   --unit NAME       name for the panel's own unit           (default squidadmin)
#   --uninstall       remove the service, sudoers rule and account (keeps data + squid files)
#
set -euo pipefail

PREFIX=/opt/squidadmin
SVC_USER=squidadmin
PORT=8080
ORIGIN=http://localhost:5173
SQUID_UNIT=squid
UNIT=squidadmin
BIN=""
UNINSTALL=0
TLS=self-signed
ADD_TLS=0
FORCE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin)       BIN="$2"; shift 2 ;;
    --prefix)    PREFIX="$2"; shift 2 ;;
    --user)      SVC_USER="$2"; shift 2 ;;
    --port)      PORT="$2"; shift 2 ;;
    --origin)    ORIGIN="$2"; shift 2 ;;
    --service)   SQUID_UNIT="$2"; shift 2 ;;
    --unit)      UNIT="$2"; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    --no-tls)    TLS=off; shift ;;
    --tls)       ADD_TLS=1; shift ;;
    --force)     FORCE=1; shift ;;
    -h|--help)   sed -n '2,25p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mwarn:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root (sudo)"

UNIT_FILE=/etc/systemd/system/${UNIT}.service
SUDOERS_FILE=/etc/sudoers.d/${UNIT}
ENV_DIR=/etc/${UNIT}
DATA_DIR=/var/lib/${UNIT}

if [[ $UNINSTALL -eq 1 ]]; then
  log "removing ${UNIT}"
  systemctl disable --now "${UNIT}" 2>/dev/null || true
  rm -f "$UNIT_FILE" "$SUDOERS_FILE"
  systemctl daemon-reload
  if id "$SVC_USER" &>/dev/null; then userdel "$SVC_USER" 2>/dev/null || warn "could not remove user $SVC_USER"; fi
  echo "Kept (remove by hand if unwanted): $PREFIX  $ENV_DIR  $DATA_DIR  and the squid files."
  exit 0
fi

# ---------------------------------------------------------------- requirements
command -v systemctl >/dev/null || die "systemd is required (systemctl not found)"
SYSTEMCTL=$(readlink -f "$(command -v systemctl)")
SQUID=$(command -v squid || true);            [[ -n $SQUID ]]    || die "squid is not installed"
SQUID=$(readlink -f "$SQUID")
command -v htpasswd >/dev/null || die "htpasswd not found (install apache2-utils / httpd-tools)"
command -v sudo     >/dev/null || die "sudo is required"
command -v visudo   >/dev/null || die "visudo is required"

SQUID_CONF=${SQUID_CONF:-/etc/squid/squid.conf}
SQUID_DIR=$(dirname "$SQUID_CONF")
BLACKLIST=${BLACKLIST:-$SQUID_DIR/blocked_sites.txt}
PASSWD=${PASSWD:-$SQUID_DIR/passwd}
ACCESS_LOG=${ACCESS_LOG:-/var/log/squid/access.log}
[[ -f $SQUID_CONF ]] || die "$SQUID_CONF not found"

# squid's own group: whoever owns its log directory (proxy on Debian, squid on RHEL).
SQUID_GROUP=$(stat -c %G "$(dirname "$ACCESS_LOG")" 2>/dev/null || echo proxy)
getent group "$SQUID_GROUP" >/dev/null || die "group '$SQUID_GROUP' (squid's group) does not exist"

# ---------------------------------------------------------------------- binary
mkdir -p "$PREFIX/bin"
if [[ -z $BIN ]]; then
  ROOT=$(cd "$(dirname "$0")/.." && pwd)
  # One binary that carries the web interface. The frontend is rebuilt only when
  # it is missing or older than its sources (npm ci is slow), the backend always.
  BUILD_ARGS=()
  if [[ -f $ROOT/frontend/dist/index.html && -z $(find "$ROOT/frontend/src" "$ROOT/frontend/package.json" -newer "$ROOT/frontend/dist/index.html" -print -quit 2>/dev/null) ]]; then
    BUILD_ARGS=(--skip-frontend)
  fi
  log "building the panel (backend + web interface)"
  "$ROOT/scripts/build.sh" "${BUILD_ARGS[@]}"
  install -m 0755 "$ROOT/bin/squidadmin-backend" "$PREFIX/bin/squidadmin-backend"
else
  install -m 0755 "$BIN" "$PREFIX/bin/squidadmin-backend"
fi
chown -R root:root "$PREFIX"; chmod 0755 "$PREFIX" "$PREFIX/bin"

# ------------------------------------------------------- check, then back up
# Nothing of squid's has been touched yet. The check reads the configuration
# and says what the panel will change; a blocker stops the installation here.
log "checking the existing squid configuration (nothing is changed)"
set +e
SQUID_CONF_PATH="$SQUID_CONF" SQUID_BIN="$SQUID" SQUID_BLACKLIST_PATH="$BLACKLIST" \
  SQUID_PASSWD_PATH="$PASSWD" SQUID_ACCESS_LOG="$ACCESS_LOG" \
  "$PREFIX/bin/squidadmin-backend" preflight
PREFLIGHT=$?
set -e
if [[ $PREFLIGHT -eq 1 && $FORCE -ne 1 ]]; then
  die "the check above found a blocker; nothing was changed (fix it, or re-run with --force)"
elif [[ $PREFLIGHT -gt 1 ]]; then
  die "the pre-install check could not run; nothing was changed"
fi

# A full copy of squid's configuration directory, with owners and modes, so
# deploy/rollback.sh can put back exactly what was there before.
BACKUP_DIR=/var/backups/${UNIT}
install -d -m 0700 -o root -g root "$BACKUP_DIR"
SQUID_BACKUP=$BACKUP_DIR/squid-etc-$(date +%Y%m%d-%H%M%S).tgz
tar -czpf "$SQUID_BACKUP" -C "$(dirname "$SQUID_DIR")" "$(basename "$SQUID_DIR")"
chmod 0600 "$SQUID_BACKUP"
log "backed up $SQUID_DIR to $SQUID_BACKUP (undo: sudo ./deploy/rollback.sh)"
# Keep the 10 newest.
ls -1t "$BACKUP_DIR"/squid-etc-*.tgz 2>/dev/null | tail -n +11 | xargs -r rm -f

# ---------------------------------------------------------------------- account
if ! id "$SVC_USER" &>/dev/null; then
  log "creating system user $SVC_USER"
  useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$SVC_USER"
fi
# Read squid's access.log (0640 squid:squid) for the live log page.
usermod -aG "$SQUID_GROUP" "$SVC_USER"

install -d -m 0750 -o "$SVC_USER" -g "$SVC_USER" "$DATA_DIR"

# ------------------------------------------------------------ squid file access
log "granting $SVC_USER write access to the squid files it manages"
[[ -e $SQUID_CONF.orig ]] || cp -p "$SQUID_CONF" "$SQUID_CONF.orig"
chgrp "$SVC_USER" "$SQUID_CONF"; chmod 0664 "$SQUID_CONF"

# List files squid itself must be able to read: owner is the panel, group is squid's.
for f in "$BLACKLIST" "$PASSWD"; do
  [[ -e $f ]] || : > "$f"
  chown "$SVC_USER:$SQUID_GROUP" "$f"
done
chmod 0664 "$BLACKLIST"
chmod 0640 "$PASSWD"   # password hashes: not world-readable

# Downloaded block lists: the panel writes them, squid (any user) reads them.
BLOCKLIST_DIR=${BLOCKLIST_DIR:-$SQUID_DIR/blocklists}
install -d -m 0755 -o "$SVC_USER" -g "$SQUID_GROUP" "$BLOCKLIST_DIR"

# --------------------------------------------------------------------- sudoers
# Fixed command lines only — no wildcards, so the panel can't be turned into a
# general root shell. `stop`/`restart` use --no-block because squid waits for
# open connections on shutdown.
log "installing sudoers rule"
TMP=$(mktemp)
cat > "$TMP" <<EOF
# Managed by squidadmin deploy/install.sh
Defaults:${SVC_USER} !requiretty
${SVC_USER} ALL=(root) NOPASSWD: \\
  ${SYSTEMCTL} start ${SQUID_UNIT}, \\
  ${SYSTEMCTL} reload ${SQUID_UNIT}, \\
  ${SYSTEMCTL} stop --no-block ${SQUID_UNIT}, \\
  ${SYSTEMCTL} restart --no-block ${SQUID_UNIT}, \\
  ${SYSTEMCTL} enable ${SQUID_UNIT}, \\
  ${SYSTEMCTL} disable ${SQUID_UNIT}, \\
  ${SQUID} -k rotate
EOF
visudo -cf "$TMP" >/dev/null || { rm -f "$TMP"; die "generated sudoers file is invalid"; }
install -m 0440 -o root -g root "$TMP" "$SUDOERS_FILE"; rm -f "$TMP"

# ------------------------------------------------------------------ environment
install -d -m 0750 -o root -g "$SVC_USER" "$ENV_DIR"
if [[ ! -f $ENV_DIR/env ]]; then
  log "writing $ENV_DIR/env"
  cat > "$ENV_DIR/env" <<EOF
PORT=${PORT}
DB_PATH=${DATA_DIR}/squidadmin.db
FRONTEND_ORIGIN=${ORIGIN}

SQUID_CONF_PATH=${SQUID_CONF}
SQUID_ACCESS_LOG=${ACCESS_LOG}
SQUID_BIN=${SQUID}
SQUID_BLACKLIST_PATH=${BLACKLIST}
SQUID_BLOCKLIST_DIR=${BLOCKLIST_DIR}
SQUID_PASSWD_PATH=${PASSWD}
SQUID_SERVICE=${SQUID_UNIT}
SYSTEMCTL_BIN=${SYSTEMCTL}

# The panel runs unprivileged and reaches squid through the sudoers rule above.
SQUID_USE_SUDO=true
SQUID_MANAGER=systemd

# HTTPS served by the panel itself: "self-signed" (a certificate the panel makes in
# ${DATA_DIR}/tls; browsers warn once, compare the fingerprint from
# journalctl -u ${UNIT}), "files" (TLS_CERT_FILE, TLS_KEY_FILE; re-read when replaced)
# or "off" (plain HTTP, only behind a reverse proxy with BIND_ADDR=127.0.0.1).
TLS_MODE=${TLS}
#TLS_CERT_FILE=/etc/ssl/certs/panel.pem
#TLS_KEY_FILE=/etc/ssl/private/panel.key

# Set to true when a reverse proxy in front of the panel serves HTTPS (with
# TLS_MODE the panel marks its cookie Secure by itself).
COOKIE_SECURE=false

# First-start admin: leave ADMIN_PASSWORD unset and a random one is printed once
# in the service log (journalctl -u ${UNIT}).
ADMIN_USERNAME=admin
EOF
  chown root:"$SVC_USER" "$ENV_DIR/env"; chmod 0640 "$ENV_DIR/env"
elif [[ $ADD_TLS -eq 1 ]]; then
  if grep -qE '^[[:space:]]*TLS_MODE=' "$ENV_DIR/env"; then
    warn "$ENV_DIR/env already sets TLS_MODE — left untouched"
  else
    log "turning on HTTPS (TLS_MODE=self-signed) in $ENV_DIR/env"
    printf '\n# Added by install.sh --tls: HTTPS with a self-signed certificate.\nTLS_MODE=self-signed\n' >> "$ENV_DIR/env"
  fi
else
  warn "$ENV_DIR/env already exists — left untouched (use --tls to turn on HTTPS)"
fi

# ------------------------------------------------------------------------ unit
log "installing systemd unit"
cat > "$UNIT_FILE" <<EOF
[Unit]
Description=Squid Admin Panel
After=network.target ${SQUID_UNIT}.service
Wants=${SQUID_UNIT}.service

[Service]
Type=simple
User=${SVC_USER}
Group=${SVC_USER}
SupplementaryGroups=${SQUID_GROUP}
EnvironmentFile=${ENV_DIR}/env
WorkingDirectory=${DATA_DIR}
ExecStart=${PREFIX}/bin/squidadmin-backend
Restart=on-failure
RestartSec=2

# Hardening. NoNewPrivileges must stay OFF: the panel calls sudo for the few
# squid commands allowed above, and sudo is setuid.
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=full
# The two extra paths are only for the sudo child of "systemctl enable/disable squid",
# which writes symlinks under /etc/systemd/system and /etc/rc*.d (read-only under
# ProtectSystem=full). A leading "-" makes a path optional (rc*.d differs per distro).
# The panel process itself gains no new command: sudoers still allows only the fixed list.
ReadWritePaths=${SQUID_DIR} ${DATA_DIR} /etc/systemd/system -/etc/rc0.d -/etc/rc1.d -/etc/rc2.d -/etc/rc3.d -/etc/rc4.d -/etc/rc5.d -/etc/rc6.d -/etc/rcS.d
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "${UNIT}" >/dev/null
# Only this start's log lines: the panel prints its route table after the
# password and certificate lines, so "the last N lines" would miss them.
STARTED=$(date +%s)
systemctl restart "${UNIT}"
sleep 2
startlog() { journalctl -u "${UNIT}" --no-pager --since "@${STARTED}" 2>/dev/null; }

if systemctl is-active --quiet "${UNIT}"; then
  SCHEME=http
  if grep -qE '^[[:space:]]*TLS_MODE=(self-signed|files)' "$ENV_DIR/env" 2>/dev/null; then SCHEME=https; fi
  log "${UNIT} is running as user ${SVC_USER}: open ${SCHEME}://$(hostname -I 2>/dev/null | awk '{print $1}'):${PORT}"
  if [[ $SCHEME == https ]]; then
    startlog | grep -E "certificate SHA-256" | tail -1 | sed 's/.*https: /  /' || true
  fi
  echo
  echo "First-start admin password (shown once):"
  startlog | grep -E "username:|password:" || echo "  (already created earlier — see journalctl -u ${UNIT})"
else
  startlog | grep -v '\[GIN-debug\]' | tail -30 >&2 || true
  die "${UNIT} failed to start"
fi
