#!/usr/bin/env bash
#
# Company-scale measurement of the statistics: writes a synthetic access.log
# shaped like a working day (cmd/loadgen), reads it through the panel's real
# ingest path, fills weeks of history and times every report.
#
#   scripts/loadtest.sh                      4000 users, 2500 requests each, 30 days
#   USERS=1000 REQUESTS=1000 DAYS=7 scripts/loadtest.sh
#
# Needs a few GB of free disk in LOADTEST_DIR (default ~/.cache/squidadmin-loadtest);
# the generated log is about 120 bytes per request.
#
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." >/dev/null && pwd)
DIR=${LOADTEST_DIR:-$HOME/.cache/squidadmin-loadtest}
mkdir -p "$DIR"
rm -f "$DIR"/load.db*

cd "$ROOT/backend"
go run ./cmd/loadgen -users "${USERS:-4000}" -requests "${REQUESTS:-2500}" -out "$DIR/access.log"
LOADTEST_LOG="$DIR/access.log" LOADTEST_DAYS="${DAYS:-30}" LOADTEST_DIR="$DIR" \
  go test -tags loadtest -run CompanyScale -timeout 60m -v ./internal/monitor | grep -v '^=== RUN'
