#!/usr/bin/env bash
source "$(dirname "$0")/env.sh"
if mysqladmin --no-defaults --socket="$SOCKET" ping >/dev/null 2>&1; then
  mysqladmin --no-defaults --socket="$SOCKET" -u root shutdown && echo "[db] stopped"
elif [ -f "$DB_PID" ] && kill -0 "$(cat "$DB_PID")" 2>/dev/null; then
  kill "$(cat "$DB_PID")" && echo "[db] killed pid $(cat "$DB_PID")"
else
  echo "[db] not running"
fi
