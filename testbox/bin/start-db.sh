#!/usr/bin/env bash
# Launch a private, user-owned MariaDB instance on 127.0.0.1:$DB_PORT and seed it.
source "$(dirname "$0")/env.sh"

if [ -f "$DB_PID" ] && kill -0 "$(cat "$DB_PID")" 2>/dev/null; then
  echo "[db] already running (pid $(cat "$DB_PID"))"; exit 0
fi

if [ ! -d "$DATADIR/mysql" ]; then
  echo "[db] initializing datadir at $DATADIR"
  mariadb-install-db --no-defaults \
    --datadir="$DATADIR" \
    --auth-root-authentication-method=normal \
    --skip-test-db >/dev/null
fi

echo "[db] starting mariadbd on 127.0.0.1:$DB_PORT"
nohup mariadbd --no-defaults \
  --datadir="$DATADIR" \
  --socket="$SOCKET" \
  --port="$DB_PORT" \
  --bind-address=127.0.0.1 \
  --pid-file="$DB_PID" \
  --skip-name-resolve=0 \
  >"$DB_LOG" 2>&1 &

for i in $(seq 1 60); do
  if mysqladmin --no-defaults --socket="$SOCKET" ping >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done
if ! mysqladmin --no-defaults --socket="$SOCKET" ping >/dev/null 2>&1; then
  echo "[db] FAILED to start; see $DB_LOG"; tail -20 "$DB_LOG"; exit 1
fi

echo "[db] seeding schema"
mysql --no-defaults --socket="$SOCKET" -u root < "$TESTBOX/db/init.sql"
echo "[db] ready: mysql://webapp@127.0.0.1:$DB_PORT/shopdb (socket: $SOCKET)"
