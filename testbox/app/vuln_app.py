#!/usr/bin/env python3
"""RSMap testbox: a deliberately vulnerable web app (AUTHORIZED LOCAL TESTING
ONLY). Binds 127.0.0.1 and talks to the private MariaDB testbox instance.

Every endpoint except /safe concatenates user input straight into SQL. Do not
deploy this anywhere reachable.
"""
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote_plus

import pymysql

DB = dict(
    host=os.environ.get("TESTBOX_DB_HOST", "127.0.0.1"),
    port=int(os.environ.get("TESTBOX_DB_PORT", "13306")),
    user=os.environ.get("TESTBOX_DB_USER", "webapp"),
    password=os.environ.get("TESTBOX_DB_PASS", "webapp"),
    database=os.environ.get("TESTBOX_DB_NAME", "shopdb"),
)
PORT = int(os.environ.get("TESTBOX_APP_PORT", "8888"))

# Large, static filler so a row-found page is clearly, stably distinct from a
# no-row page (keeps boolean page-signature ratios well separated).
FILLER = ("Welcome back, valued user. Your dashboard has twelve new "
          "notifications, three pending invoices, and a long list of recent "
          "activity entries spanning many ordinary lines of page content. ") * 6


def connect():
    return pymysql.connect(**DB, autocommit=True, connect_timeout=10)


def render_rows(rows):
    out = ["<html><body>", "<h1>Account</h1>"]
    if rows:
        # Found: big, stable page (filler dominates the signature).
        out.append(f"<p>{FILLER}</p>")
        for r in rows:
            cells = " ".join("" if v is None else str(v) for v in r)
            out.append(f"<div class='row'>{cells}</div>")
    else:
        # Not found: short, clearly different page so TRUE/FALSE pages
        # separate under the Dice-coefficient trueness thresholds.
        out.append("<p>No matching record.</p>")
    out.append("</body></html>")
    return "\n".join(out)


def run_reflect(sql):
    """Vulnerable: run sql, reflect rows, and ECHO any DB error into the page."""
    try:
        conn = connect()
        with conn.cursor() as cur:
            cur.execute(sql)
            rows = cur.fetchall()
        conn.close()
        return render_rows(rows)
    except Exception as e:  # noqa: BLE001 - echoing the raw error is the point
        return (f"<html><body><h1>Query error</h1><pre>{e}</pre>"
                f"<p>{FILLER}</p></body></html>")


def run_blind(sql):
    """Vulnerable but blind: no reflection, errors swallowed. Row -> Welcome,
    otherwise -> No such user. Forces boolean/time retrieval channels."""
    try:
        conn = connect()
        with conn.cursor() as cur:
            cur.execute(sql)
            rows = cur.fetchall()
        conn.close()
        found = bool(rows)
    except Exception:  # noqa: BLE001
        found = False
    if found:
        return f"<html><body><h1>Welcome back, valued user.</h1><p>{FILLER}</p></body></html>"
    return "<html><body><h1>No such user.</h1></body></html>"


def run_safe(id_val):
    """NOT vulnerable: parameterized query."""
    try:
        conn = connect()
        with conn.cursor() as cur:
            cur.execute("SELECT id, username, bio FROM users WHERE id = %s", (id_val,))
            rows = cur.fetchall()
        conn.close()
        return render_rows(rows)
    except Exception as e:  # noqa: BLE001
        return f"<html><body><p>bad request</p><p>{FILLER}</p></body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "testbox/1.0"

    def log_message(self, *a):  # quiet
        pass

    def _send(self, body, code=200):
        data = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _qs(self):
        return parse_qs(urlparse(self.path).query, keep_blank_values=True)

    def _first(self, qs, key, default):
        v = qs.get(key)
        return v[0] if v else default

    def _cookie(self, name, default):
        # PHP-like: raw value after "name=" up to the next ";", URL-decoded.
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            part = part.strip()
            if part.startswith(name + "="):
                return unquote_plus(part[len(name) + 1:])
        return default

    def do_GET(self):
        path = urlparse(self.path).path
        qs = self._qs()
        if path == "/num":
            idv = self._first(qs, "id", "1")
            return self._send(run_reflect(
                f"SELECT id, username, bio FROM users WHERE id = {idv}"))
        if path == "/str":
            name = self._first(qs, "name", "alice")
            return self._send(run_reflect(
                f"SELECT id, username, bio FROM users WHERE username = '{name}'"))
        if path == "/pref":
            uid = self._cookie("uid", "1")
            return self._send(run_reflect(
                f"SELECT id, username, bio FROM users WHERE id = {uid}"))
        if path == "/track":
            hv = self.headers.get("X-User-Id", "1")
            return self._send(run_reflect(
                f"SELECT id, username, bio FROM users WHERE id = {hv}"))
        if path == "/blind":
            idv = self._first(qs, "id", "1")
            return self._send(run_blind(
                f"SELECT id FROM users WHERE id = {idv}"))
        if path == "/safe":
            return self._send(run_safe(self._first(qs, "id", "1")))
        if path == "/":
            return self._send("<html><body>testbox: /num /str /pref /track "
                              "/blind /safe (POST /login)</body></html>")
        return self._send("<html><body>not found</body></html>", 404)

    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        form = parse_qs(body, keep_blank_values=True)
        if path == "/login":
            user = (form.get("user") or ["admin"])[0]
            pw = (form.get("pw") or ["x"])[0]
            # `user` is the injectable point; `pw` is accepted but unused so
            # the baseline (user=alice) returns a row (keeps boolean usable).
            _ = pw
            return self._send(run_reflect(
                "SELECT id, username, bio FROM users "
                f"WHERE username = '{user}'"))
        return self._send("<html><body>not found</body></html>", 404)


def main():
    # Fail fast if the DB is unreachable.
    try:
        connect().close()
    except Exception as e:  # noqa: BLE001
        print(f"[testbox] cannot reach DB {DB['host']}:{DB['port']}: {e}",
              file=sys.stderr)
        sys.exit(1)
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"[testbox] serving on http://127.0.0.1:{PORT} -> "
          f"mysql {DB['user']}@{DB['host']}:{DB['port']}/{DB['database']}")
    srv.serve_forever()


if __name__ == "__main__":
    main()
