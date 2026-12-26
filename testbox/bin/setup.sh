#!/usr/bin/env bash
# One-time setup: Python venv + PyMySQL, repair sqlmap, build rsmap release.
source "$(dirname "$0")/env.sh"
echo "== python venv + pymysql =="
[ -d "$VENV" ] || python3 -m venv "$VENV"
"$VENV/bin/pip" install --quiet --upgrade pip
"$VENV/bin/pip" install --quiet pymysql
"$VENV/bin/python" -c "import pymysql; print('pymysql', pymysql.__version__)"

echo "== sqlmap (pipx) =="
pipx install --force sqlmap >/dev/null 2>&1 || pipx reinstall sqlmap || true
sqlmap --version 2>&1 | head -1 || echo "WARN: sqlmap not runnable"

echo "== build rsmap (release) =="
( cd "$REPO" && cargo build --release -p rsmap-cli )
echo "rsmap: $REPO/target/release/rsmap"
