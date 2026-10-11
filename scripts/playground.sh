#!/usr/bin/env bash
#
# Playground: an isolated Squid + the panel, to try things by hand and to run the
# saved scenario against. It never touches the system Squid, /etc/squid, the
# installed panel or root: everything lives in one folder and runs as you.
#
#   scripts/playground.sh start [--build]   start (creates everything on first run)
#   scripts/playground.sh info              addresses, password, how to point a browser at it
#   scripts/playground.sh test              run the saved scenario (deploy/e2e/playground_check.py)
#   scripts/playground.sh status | stop | reset
#
# Squid listens on :3129 and the panel on http://localhost:18090 (override with
# PLAYGROUND_SQUID_PORT / PLAYGROUND_PANEL_PORT; data in PLAYGROUND_DIR,
# the proxy login cache is 10 seconds here (PLAYGROUND_AUTH_TTL) so revocations show fast,
# default ~/.squidadmin-playground). `reset` throws the panel's data and Squid's
# config away and starts again from scratch.
#
set -euo pipefail
unset CDPATH   # a set CDPATH makes `cd` print the path and breaks $(cd ... && pwd)

ROOT=$(cd "$(dirname "$0")/.." >/dev/null && pwd)
PG=${PLAYGROUND_DIR:-$HOME/.squidadmin-playground}
SQUID_PORT=${PLAYGROUND_SQUID_PORT:-3129}
PANEL_PORT=${PLAYGROUND_PANEL_PORT:-18090}
PANEL_BIN=$ROOT/bin/squidadmin-backend
REAL_SQUID=${SQUID_BIN:-$(command -v squid || true)}
[[ -x ${REAL_SQUID:-} ]] || REAL_SQUID=/usr/sbin/squid

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

CONF=$PG/etc/squid.conf
WRAPPER=$PG/etc/squid-playground
PANEL_DIR=$PG/panel
PW_FILE=$PANEL_DIR/admin.pw            # the password you use
INIT_PW_FILE=$PANEL_DIR/admin.first.pw # bootstrap password: the panel makes you change it at first login
SQUID_PID=$PG/run/squid.pid
PANEL_PID=$PANEL_DIR/panel.pid

alive() { [[ -f $1 ]] && kill -0 "$(cat "$1")" 2>/dev/null; }

# The playground's Squid, found by its config path: its pid file can vanish (an older
# instance that was still shutting down deletes the file of the new one on its way out).
squid_pid() {
  if alive "$SQUID_PID"; then cat "$SQUID_PID"; return; fi
  pgrep -o -f -- "-f $CONF( |\$)" 2>/dev/null | head -1 || true
}
squid_running() { [[ -n $(squid_pid) ]]; }

lan_ip() { hostname -I 2>/dev/null | awk '{print $1}'; }

ensure_files() {
  mkdir -p "$PG"/{etc,log,run,lists} "$PANEL_DIR"
  chmod 700 "$PANEL_DIR"

  if [[ ! -f $CONF ]]; then
    log "writing the playground squid.conf"
    cat > "$CONF" <<CONF
# Squid Admin playground: an isolated Squid for trying the panel (scripts/playground.sh).
# Modelled on the stock configuration the panel is written for.
http_port $SQUID_PORT
visible_hostname playground
pid_filename $PG/run/squid.pid
coredump_dir $PG/run
access_log stdio:$PG/log/access.log squid
cache_log $PG/log/cache.log
cache_store_log none
logfile_rotate 0
cache_mem 64 MB

acl localnet src 10.0.0.0/8
acl localnet src 172.16.0.0/12
acl localnet src 192.168.0.0/16
acl SSL_ports port 443
acl Safe_ports port 80
acl Safe_ports port 443
acl Safe_ports port 1025-65535
acl CONNECT method CONNECT

http_access deny !Safe_ports
http_access deny CONNECT !SSL_ports
http_access allow localhost manager
http_access deny manager
http_access allow localhost
http_access deny to_localhost
http_access deny all
CONF
  fi
  # The file as first written: the scenario puts it back to play a package
  # upgrade that installs the maintainer's squid.conf.
  [[ -f $PG/etc/squid.conf.stock ]] || cp "$CONF" "$PG/etc/squid.conf.stock"

  # The panel runs "squid -k ..." without a config path; this wrapper points it at
  # the playground's file. A later -f (the panel's own -k parse -f <temp file>) wins.
  cat > "$WRAPPER" <<WRAP
#!/bin/sh
exec "$REAL_SQUID" -f "$CONF" "\$@"
WRAP
  chmod +x "$WRAPPER"
  touch "$PG/etc/blocked_sites.txt" "$PG/etc/passwd"

  umask 077
  for f in "$PW_FILE" "$INIT_PW_FILE"; do
    [[ -f $f ]] || printf 'Pg-%s-7' "$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 14)" > "$f"
  done
}

start_squid() {
  if squid_running; then return; fi
  log "starting Squid on :$SQUID_PORT"
  "$REAL_SQUID" -f "$CONF" -k parse >/dev/null 2>"$PG/log/parse.err" || { cat "$PG/log/parse.err" >&2; die "squid.conf does not parse"; }
  "$REAL_SQUID" -f "$CONF"
  for _ in $(seq 1 30); do alive "$SQUID_PID" && return; sleep 0.3; done
  die "Squid did not start; see $PG/log/cache.log"
}

start_panel() {
  if alive "$PANEL_PID"; then return; fi
  [[ -x $PANEL_BIN ]] || die "$PANEL_BIN is missing: run scripts/build.sh (or: scripts/playground.sh start --build)"
  log "starting the panel on http://localhost:$PANEL_PORT"
  (
    cd "$PANEL_DIR"
    env PORT="$PANEL_PORT" BIND_ADDR=127.0.0.1 \
      DB_PATH="$PANEL_DIR/panel.db" \
      SQUID_CONF_PATH="$CONF" SQUID_BIN="$WRAPPER" SQUID_MANAGER=direct \
      SQUID_ACCESS_LOG="$PG/log/access.log" SQUID_LOG_DIR="$PG/log" \
      SQUID_BLACKLIST_PATH="$PG/etc/blocked_sites.txt" SQUID_PASSWD_PATH="$PG/etc/passwd" \
      SQUID_BLOCKLIST_DIR="$PG/lists" \
      SQUID_MANAGER_URL="http://127.0.0.1:$SQUID_PORT/squid-internal-mgr/info" \
      SQUID_AUTH_CREDENTIALS_TTL="${PLAYGROUND_AUTH_TTL:-10 seconds}" \
      REAPPLY_CHECK_SECONDS="${PLAYGROUND_REAPPLY_SECONDS:-3}" \
      FRONTEND_ORIGIN="http://localhost:$PANEL_PORT" \
      ADMIN_USERNAME=admin ADMIN_PASSWORD="$(cat "$INIT_PW_FILE")" \
      setsid nohup "$PANEL_BIN" > "$PANEL_DIR/panel.log" 2>&1 &
    echo $! > "$PANEL_PID"
  )
  for _ in $(seq 1 40); do
    curl -fs "http://127.0.0.1:$PANEL_PORT/api/health" >/dev/null 2>&1 && return
    alive "$PANEL_PID" || { tail -5 "$PANEL_DIR/panel.log" >&2; die "the panel exited; see $PANEL_DIR/panel.log (is port $PANEL_PORT taken?)"; }
    sleep 0.3
  done
  die "the panel did not answer on :$PANEL_PORT"
}

# The panel makes the first admin change the bootstrap password. Do that once here, so
# the playground opens with a ready-to-use login and no forced dialog.
settle_password() {
  python3 - "http://127.0.0.1:$PANEL_PORT" "http://localhost:$PANEL_PORT" "$(cat "$INIT_PW_FILE")" "$(cat "$PW_FILE")" <<'PY'
import http.cookiejar, json, sys, urllib.error, urllib.request
base, origin, first, final = sys.argv[1:5]

def call(op, method, path, body):
    req = urllib.request.Request(base + "/api" + path, method=method, data=json.dumps(body).encode())
    for k, v in (("Content-Type", "application/json"), ("Origin", origin), ("X-Requested-With", "squidadmin")):
        req.add_header(k, v)
    try:
        with op.open(req, timeout=30) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")

op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
s, r = call(op, "POST", "/auth/login", {"username": "admin", "password": final})
if s == 200:
    sys.exit(0)                      # already settled (or you chose your own: leave it alone)
s, r = call(op, "POST", "/auth/login", {"username": "admin", "password": first})
if s == 200 and r["user"].get("must_change_password"):
    s, r = call(op, "PUT", "/auth/password", {"old_password": first, "new_password": final})
    sys.exit(0 if s == 200 else f"could not set the playground password: {s} {r}")
sys.exit(0)
PY
}

stop_all() {
  if alive "$PANEL_PID"; then kill "$(cat "$PANEL_PID")" 2>/dev/null || true; log "panel stopped"; fi
  rm -f "$PANEL_PID"
  if squid_running; then
    local pid; pid=$(squid_pid)
    if alive "$SQUID_PID"; then "$REAL_SQUID" -f "$CONF" -k shutdown 2>/dev/null || true; else kill -TERM "$pid" 2>/dev/null || true; fi
    for _ in $(seq 1 80); do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
    log "Squid stopped"
  fi
}

info() {
  local lan; lan=$(lan_ip)
  cat <<INFO

  Panel        http://localhost:$PANEL_PORT
  Username     admin
  Password     $(cat "$PW_FILE")
  Proxy        127.0.0.1:$SQUID_PORT   (from this machine)${lan:+, $lan:$SQUID_PORT (as a "LAN" client)}
  Files        $PG   (config: etc/squid.conf, log: log/access.log)

  Try it with curl:
    curl -x http://127.0.0.1:$SQUID_PORT http://example.com/ -I        # allowed
    (panel: "Bloklangan domenlar" -> add example.com)
    curl -x http://127.0.0.1:$SQUID_PORT http://example.com/ -I        # 403 now
    tail -f $PG/log/access.log                                         # what squid saw

  In a browser: set the HTTP proxy to 127.0.0.1 port $SQUID_PORT (Firefox: Settings -> Network
  -> Manual proxy). Clients on the LAN address ($lan) are asked to log in once you add
  a proxy user; 127.0.0.1 is never asked (the stock "allow localhost" rule).

  scripts/playground.sh test    run the saved scenario     |  reset   start from scratch
INFO
}

cmd=${1:-info}
case $cmd in
  start)
    if [[ ${2:-} == --build ]]; then "$ROOT/scripts/build.sh"; fi
    ensure_files; start_squid; start_panel; settle_password; info ;;
  stop)   stop_all ;;
  status)
    squid_running && echo "Squid:  running (pid $(squid_pid), :$SQUID_PORT)" || echo "Squid:  stopped"
    alive "$PANEL_PID" && echo "Panel:  running (pid $(cat "$PANEL_PID"), http://localhost:$PANEL_PORT)" || echo "Panel:  stopped" ;;
  info)   [[ -f $PW_FILE ]] || die "not started yet: scripts/playground.sh start"; info ;;
  reset)
    stop_all
    log "removing $PG"; rm -rf "$PG"
    ensure_files; start_squid; start_panel; settle_password; info ;;
  test)
    [[ -f $PW_FILE ]] || die "not started yet: scripts/playground.sh start"
    alive "$PANEL_PID" && squid_running || die "the playground is not running: scripts/playground.sh start"
    PG_PANEL="http://127.0.0.1:$PANEL_PORT" PG_PROXY_PORT="$SQUID_PORT" PG_PASSWORD="$(cat "$PW_FILE")" \
      PG_DIR="$PG" PG_LAN_IP="$(lan_ip)" python3 "$ROOT/deploy/e2e/playground_check.py" "${@:2}" ;;
  -h|--help|help) sed -n '2,17p' "$0" ;;
  *) die "unknown command '$cmd' (start, stop, status, info, test, reset)" ;;
esac
