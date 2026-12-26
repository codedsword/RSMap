#!/usr/bin/env bash
# Launch the vulnerable app on 127.0.0.1:$APP_PORT.
source "$(dirname "$0")/env.sh"
if [ -f "$APP_PID" ] && kill -0 "$(cat "$APP_PID")" 2>/dev/null; then
  echo "[app] already running (pid $(cat "$APP_PID"))"; exit 0
fi
PY="$VENV/bin/python"; [ -x "$PY" ] || PY=python3
nohup "$PY" "$TESTBOX/app/vuln_app.py" >"$APP_LOG" 2>&1 &
echo $! > "$APP_PID"
for i in $(seq 1 40); do
  if curl -s -o /dev/null "$BASE/"; then break; fi
  sleep 0.25
done
if ! curl -s -o /dev/null "$BASE/"; then
  echo "[app] FAILED to start; see $APP_LOG"; tail -20 "$APP_LOG"; exit 1
fi
echo "[app] ready: $BASE (pid $(cat "$APP_PID"))"
