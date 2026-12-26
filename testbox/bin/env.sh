#!/usr/bin/env bash
# Shared paths/config for the RSMap testbox. Source this.
set -euo pipefail
TESTBOX="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export TESTBOX
export REPO="$(cd "$TESTBOX/.." && pwd)"
export DATADIR="$TESTBOX/mysql-data"
export SOCKET="$DATADIR/mysql.sock"
export DB_PORT="${TESTBOX_DB_PORT:-13306}"
export APP_PORT="${TESTBOX_APP_PORT:-8888}"
export OUT="$TESTBOX/out"
export VENV="$TESTBOX/.venv"
export DB_PID="$OUT/mariadb.pid"
export APP_PID="$OUT/app.pid"
export DB_LOG="$OUT/mariadb.log"
export APP_LOG="$OUT/app.log"
export BASE="http://127.0.0.1:$APP_PORT"
mkdir -p "$OUT"
# App DB connection (webapp over TCP)
export TESTBOX_DB_HOST=127.0.0.1
export TESTBOX_DB_PORT DB_PORT
export TESTBOX_DB_USER=webapp
export TESTBOX_DB_PASS=webapp
export TESTBOX_DB_NAME=shopdb
export TESTBOX_APP_PORT="$APP_PORT"
