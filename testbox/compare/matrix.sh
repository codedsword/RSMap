#!/usr/bin/env bash
# Run the full rsmap <-> sqlmap parity matrix against the live testbox.
source "$(dirname "$0")/../bin/env.sh"
[ -x "$REPO/target/release/rsmap" ] || { echo "build rsmap first (bin/setup.sh)"; exit 1; }
command -v sqlmap >/dev/null || { echo "sqlmap not on PATH"; exit 1; }
curl -s -o /dev/null "$BASE/" || { echo "app not up (bin/start-app.sh)"; exit 1; }
PY="$VENV/bin/python"; [ -x "$PY" ] || PY=python3
exec "$PY" "$(dirname "$0")/diff.py"
