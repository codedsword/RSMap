# Roadmap to full sqlmap parity

- **v0.1 — Detection core** ✅
- **v0.2 — Enumeration/extraction** ✅: banner, users, DBs, tables, columns,
  dump, `--sql-query`/`--sql-shell`; blind data-retrieval engine (MySQL-first).
- **v0.3 — DBMS breadth** ✅: PostgreSQL, MSSQL, Oracle and SQLite payload
  packs — per-DBMS catalogs, pagination, string/blind primitives, error-based
  extraction (MySQL/PostgreSQL/MSSQL/Oracle), active (not just passive) DBMS
  fingerprinting for all five, and time-based blind (MySQL/PostgreSQL/Oracle
  inline; MSSQL via a minimal stacked-query `WAITFOR`, the one piece of the
  `S`/stacked-queries technique pulled forward from v0.4 — the full
  technique, for OS/file access, is still reserved there; SQLite has no
  sleep primitive to build on, with or without stacking). Detection and full
  extraction verified end-to-end against live MySQL/PostgreSQL/MSSQL/Oracle/
  SQLite targets, every (DBMS × applicable technique) cell independently —
  see [PROGRESS.md](PROGRESS.md) for the bugs that verification found and
  fixed.
- **v0.4 — Evasion & request realism** ✅: a tamper-script subsystem
  (`--tamper`, semantics-preserving transforms applied at the single payload
  chokepoint; ships `space2comment` + `randomcase`), a `--level`/`--risk`
  payload matrix (level widens the injection-boundary set and request places,
  risk gates the noisier OR/time payloads), HTTP auth (`--auth-type basic|
  bearer` + `--auth-cred`), anti-CSRF token fetch-and-resend (`--csrf-token`/
  `--csrf-url`), HTTP/2 (`--http2` prior-knowledge; TLS ALPN h2 already
  default), and Tor (`--tor`/`--tor-port`, via a `socks5h` proxy). See
  [PROGRESS.md](PROGRESS.md) for exactly what each covers and the pieces
  explicitly deferred (digest/NTLM auth, per-request single-use CSRF refresh,
  the wider sqlmap tamper library).
- **v0.5 — Advanced retrieval & optimization**: DNS exfiltration, session
  resume, prefetch/caching. ✅
- **v0.6 — File & OS access**: `--file-read/-write`, `--os-shell`, `--os-cmd`.
- **v0.7 — Full coverage & parity hardening**: remaining DBMSes, WAF
  fingerprinting, `--crawl`/`--forms`, parity test suite vs upstream.
- **vNext**: structured JSON/SARIF, embeddable library, optional TUI.

Do not redefine a stage to make it "done" — implement the scope or get
explicit agreement from the user to change it (see `CLAUDE.md`).
