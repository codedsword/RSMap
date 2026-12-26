#!/usr/bin/env bash
source "$(dirname "$0")/env.sh"
if [ -f "$APP_PID" ] && kill -0 "$(cat "$APP_PID")" 2>/dev/null; then
  kill "$(cat "$APP_PID")" && echo "[app] stopped (pid $(cat "$APP_PID"))"
  rm -f "$APP_PID"
else
  echo "[app] not running"
fi
