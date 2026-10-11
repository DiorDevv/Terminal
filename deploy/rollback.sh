#!/usr/bin/env bash
#
# Puts squid back the way it was before the panel was installed (or before any
# later run of install.sh): stops the panel and restores squid's configuration
# directory from a backup install.sh made, then makes squid use it.
#
# Usage:
#   sudo ./deploy/rollback.sh                 restore the newest backup
#   sudo ./deploy/rollback.sh --list          show the backups
#   sudo ./deploy/rollback.sh --backup FILE   restore this one
#   sudo ./deploy/rollback.sh --yes ...       do not ask for confirmation
#
# The panel stays installed but stopped and disabled; remove it completely with
# `sudo ./deploy/install.sh --uninstall`. Its data (/var/lib/squidadmin) is kept.
#
set -euo pipefail

UNIT=squidadmin
SQUID_UNIT=squid
SQUID_CONF=${SQUID_CONF:-/etc/squid/squid.conf}
BACKUP=""
LIST=0
YES=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --backup)  BACKUP="$2"; shift 2 ;;
    --list)    LIST=1; shift ;;
    --yes|-y)  YES=1; shift ;;
    --unit)    UNIT="$2"; shift 2 ;;
    --service) SQUID_UNIT="$2"; shift 2 ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mwarn:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root (sudo)"

BACKUP_DIR=${BACKUP_DIR:-/var/backups/${UNIT}}
SQUID_DIR=$(dirname "$SQUID_CONF")

if [[ $LIST -eq 1 ]]; then
  ls -1t "$BACKUP_DIR"/squid-etc-*.tgz 2>/dev/null || echo "no backups in $BACKUP_DIR"
  exit 0
fi

if [[ -z $BACKUP ]]; then
  BACKUP=$(ls -1t "$BACKUP_DIR"/squid-etc-*.tgz 2>/dev/null | head -1 || true)
  [[ -n $BACKUP ]] || die "no backup found in $BACKUP_DIR"
fi
[[ -f $BACKUP ]] || die "$BACKUP not found"

# The archive must hold exactly squid's directory and nothing outside it.
TOP=$(basename "$SQUID_DIR")
if tar -tzf "$BACKUP" | grep -vqE "^${TOP}(/|$)"; then
  die "$BACKUP holds files outside ${TOP}/; refusing to extract it"
fi

echo "Restoring $SQUID_DIR from $BACKUP"
echo "The panel ($UNIT) will be stopped and disabled; squid will be reloaded with the restored configuration."
if [[ $YES -ne 1 ]]; then
  read -r -p "Continue? [y/N] " answer
  [[ $answer == [yY]* ]] || { echo "cancelled"; exit 1; }
fi

# 1. The panel must not write squid.conf (or re-apply its blocks) any more.
if systemctl list-unit-files "${UNIT}.service" >/dev/null 2>&1; then
  log "stopping and disabling ${UNIT}"
  systemctl disable --now "${UNIT}" 2>/dev/null || true
fi

# 2. Keep what is there now, in case the rollback itself has to be undone.
NOW=$BACKUP_DIR/squid-etc-before-rollback-$(date +%Y%m%d-%H%M%S).tgz
tar -czpf "$NOW" -C "$(dirname "$SQUID_DIR")" "$TOP"
chmod 0600 "$NOW"
log "current state saved to $NOW"

# 3. Restore into a fresh copy and swap it in, so squid never sees a half-written directory.
STAGE=$(mktemp -d "$(dirname "$SQUID_DIR")/.${TOP}-restore-XXXXXX")
trap 'rm -rf "$STAGE"' EXIT
tar -xzpf "$BACKUP" -C "$STAGE"
[[ -f $STAGE/$TOP/$(basename "$SQUID_CONF") ]] || die "the backup has no $(basename "$SQUID_CONF")"

SQUID=$(command -v squid || true)
if [[ -n $SQUID ]] && ! "$SQUID" -k parse -f "$STAGE/$TOP/$(basename "$SQUID_CONF")" >/dev/null 2>&1; then
  warn "squid reports problems with the restored squid.conf (it may refer to files by their final path); continuing"
fi

OLD=$(dirname "$SQUID_DIR")/.${TOP}-replaced-$(date +%s)
mv "$SQUID_DIR" "$OLD"
mv "$STAGE/$TOP" "$SQUID_DIR"
log "restored $SQUID_DIR (the replaced directory is kept as $OLD)"

# 4. Make squid use it; a reload is enough, a restart if squid is not running.
if systemctl is-active --quiet "$SQUID_UNIT"; then
  systemctl reload "$SQUID_UNIT" || systemctl restart "$SQUID_UNIT"
else
  systemctl start "$SQUID_UNIT"
fi
sleep 2
if systemctl is-active --quiet "$SQUID_UNIT"; then
  log "squid is running with the restored configuration"
else
  journalctl -u "$SQUID_UNIT" --no-pager -n 20 >&2 || true
  warn "squid is not running; the previous directory is $OLD and the state before the rollback is $NOW"
  exit 1
fi
echo
echo "Done. The panel is stopped. To remove it completely: sudo ./deploy/install.sh --uninstall"
echo "To start it again instead: sudo systemctl enable --now ${UNIT}"
