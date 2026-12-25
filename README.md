# RSMap

A from-scratch **Rust port of [sqlmap](https://sqlmap.org/)** — aiming to be
**faster** (async concurrency, native binary), **lighter** (one ~6 MB static
binary, no Python runtime), and **better** (type-safe engine, reusable library,
clear module boundaries).

> ⚠️ **Authorized testing only.** RSMap finds SQL injection vulnerabilities.
> Use it solely against systems you own or are explicitly permitted to test.

## Status — v0.3: multi-DBMS enumeration/extraction

Implemented:

- Concurrent HTTP request engine (tokio + reqwest) with per-request timing,
  bounded concurrency, retries, timeout, proxy.
- Injection-point parsing from URL query, POST body, cookies, and raw request
  files (`-r`, Burp/log format).
- Four detection techniques: **boolean-based blind**, **error-based**,
  **UNION query**, and **time-based blind**.
- DBMS fingerprinting — passive error-signature recognition for MySQL,
  PostgreSQL, MSSQL, Oracle, SQLite, DB2, Firebird, Sybase, plus active
  boolean probes (a function/pseudo-column unique to that back-end) for
  MySQL, PostgreSQL, MSSQL, Oracle and SQLite, so a point with no
  recognizable error text still gets identified instead of silently
  defaulting to MySQL's dialect.
- **Data-retrieval engine**: once a point is confirmed it reads arbitrary SQL
  scalars via the best available channel — UNION reflection, error-surfaced
  values, or a char-by-char binary search over boolean/time blind oracles.
- **Enumeration**: `--banner`, `--current-user`, `--current-db`, `--users`,
  `--dbs`, `--tables`, `--columns`, `--dump` (with `-D`/`-T`/`-C`), a scalar
  `--sql-query`, and an interactive `--sql-shell` — across **MySQL/MariaDB,
  PostgreSQL, Microsoft SQL Server, Oracle and SQLite**, each with its own
  catalog sources, pagination and string functions (force a back-end with
  `--dbms` when passive fingerprinting can't).
- Drop-in sqlmap-style CLI flags, plus a `--output-format json` extra.

Per-DBMS retrieval channels: **boolean-blind** and **UNION** work on all five
back-ends. **Error-based** has payload packs for MySQL, PostgreSQL, MSSQL and
Oracle (SQLite errors don't echo subquery results). **Time-based blind** works
on MySQL, PostgreSQL and Oracle via an inline conditional sleep
(`SLEEP`/`pg_sleep`/`DBMS_PIPE.RECEIVE_MESSAGE`), and on **MSSQL via a stacked
query** (`;IF (cond) WAITFOR DELAY ...` — T-SQL has no inline sleep
expression, so the probe terminates the original statement and appends a new
one). SQLite ships no sleep function at all, in any form, so it uses
boolean/UNION there instead.

Multi-DBMS notes: the two-level `-D`/`-T` model maps to *schema* + table, so on
PostgreSQL/MSSQL/Oracle `-D`/`--current-db` names the schema (`public`, `dbo`,
the owner). SQLite has one database and no user accounts, so `--users` is empty
and `--columns` needs SQLite ≥ 3.16 (`pragma_table_info`).

Verified against live targets (Docker: MySQL 8.0, PostgreSQL 16, MSSQL 2022,
Oracle 23ai Free, SQLite 3.46 — each with a real intentionally-vulnerable app,
not just the `wiremock` test suite), independently, in isolation, per
technique: every (DBMS × applicable technique) cell — boolean-blind and UNION
on all five; error-based on MySQL/PostgreSQL/MSSQL/Oracle; time-based blind
on MySQL/PostgreSQL/Oracle (inline) and MSSQL (stacked) — detects *and fully
extracts* (banner, current-db/user, columns, a full table dump) correctly,
byte-for-byte against seeded ground truth, including the slow full
columns+dump path for every time-based cell, not just a quick scalar.
SQLite has no error-based channel (its errors don't echo subquery results)
and no sleep primitive at all (inline or stacked), so those two cells are
genuine engine incapabilities, not untested gaps.

Nine real per-DBMS bugs, invisible to the mock-oracle suite, were found and
fixed this way (full detail in git history): PostgreSQL's `cond_sleep` was
invalid SQL (`AND <integer>`, no int→bool coercion); error-based multi-column
dumps truncated on a stray `~`; one MySQL fingerprint probe was a universal
false positive; UNION/error retrieval used a hardcoded MySQL-style `0x...`
literal, misread as PostgreSQL 16's new hex-*integer* literal, and a 3-arg
`CONCAT` invalid on Oracle; a UNION/error false positive is possible on any
engine that echoes a rejected literal back in its own error text; detection's
error-based and time-based probes were hardcoded to MySQL payloads only,
so non-MySQL targets could never be *detected* via those techniques at all;
`confirm_error` accepted any recognized DBMS error as proof the channel
works, not proof it can actually leak a value; Oracle's own `ORA-01722`
message contains a stray `~`, colliding with the value-wrap marker; and
PostgreSQL's `LENGTH`/`SUBSTRING`, plus MSSQL's `SUBSTRING` specifically
(unlike its own `LEN`), have no numeric overload, so a row count read
through the blind channel errored outright.

Not yet implemented (see roadmap): tamper/evasion, file/OS access.

## Installation

**Prerequisite:** a Rust toolchain, 1.80 or newer ([rustup.rs](https://rustup.rs)).

RSMap is not yet published to crates.io and there are no prebuilt release
binaries — install it from source. From a clone of this repository:

```sh
# Install the `rsmap` binary onto your PATH (~/.cargo/bin by default)
cargo install --path crates/rsmap-cli

rsmap --help          # verify
```

To update later, pull the latest changes and re-run the same command with
`--force`. To uninstall:

```sh
cargo uninstall rsmap-cli
```

If you'd rather not install it globally, build a standalone binary instead (see
**Build**) and run `./target/release/rsmap`.

## Build

```sh
cargo build --release    # produces target/release/rsmap
```

## Usage

```sh
# Basic GET parameter test (sqlmap-compatible flags)
rsmap -u 'http://host/vuln.php?id=1' --batch

# POST body, pick techniques, raise level/risk, JSON output
rsmap -u 'http://host/login' --data 'user=admin&pw=x' \
      --technique=BEUT --level=2 --risk=2 --output-format json

# From a saved raw HTTP request
rsmap -r request.txt --force-ssl --batch

# Detect, then enumerate: banner, current DB, and the database list
rsmap -u 'http://host/vuln.php?id=1' --batch --banner --current-db --dbs

# Dump specific columns from a table
rsmap -u 'http://host/vuln.php?id=1' --batch -D shopdb -T users -C user,pass --dump
```

Exit code: `0` if an injection point is found, `1` if clean, `2` on usage error.

## Architecture

A Cargo workspace; the engine is a library so the CLI stays a thin shell.

| Crate            | Role                                                        |
|------------------|-------------------------------------------------------------|
| `rsmap-cli`      | `rsmap` binary: arg parsing (clap), orchestration, output   |
| `rsmap-core`     | engine: model, techniques, fingerprint, detection, extraction & enumeration |
| `rsmap-http`     | request engine over reqwest; timing & page signatures       |
| `rsmap-payloads` | `Dbms`/`Technique` enums, payload templates, SQL dialects, error signatures |

## Roadmap to full sqlmap parity

- **v0.1 — Detection core** ✅
- **v0.2 — Enumeration/extraction** ✅: banner, users, DBs, tables, columns,
  dump, `--sql-query`/`--sql-shell`; blind data-retrieval engine (MySQL-first).
- **v0.3 — DBMS breadth** ✅ *(this release)*: PostgreSQL, MSSQL, Oracle and
  SQLite payload packs — per-DBMS catalogs, pagination, string/blind
  primitives, error-based extraction (MySQL/PostgreSQL/MSSQL/Oracle), active
  (not just passive) DBMS fingerprinting for all five, and time-based blind
  (MySQL/PostgreSQL/Oracle inline; MSSQL via a minimal stacked-query
  `WAITFOR`, the one piece of the `S`/stacked-queries technique pulled
  forward from v0.4 — the full technique, for OS/file access, is still
  reserved there; SQLite has no sleep primitive to build on, with or
  without stacking). Detection and full extraction verified end-to-end
  against live MySQL/PostgreSQL/MSSQL/Oracle/SQLite targets, every
  (DBMS × applicable technique) cell independently (see Status above); nine
  real per-DBMS bugs the mock-oracle suite couldn't see were found and
  fixed this way.
- **v0.4 — Evasion & request realism**: tamper scripts, `--level`/`--risk`
  payload matrix, auth, CSRF, HTTP/2, Tor.
- **v0.5 — Advanced retrieval & optimization**: DNS exfiltration, session
  resume, prefetch/caching.
- **v0.6 — File & OS access**: `--file-read/-write`, `--os-shell`, `--os-cmd`.
- **v0.7 — Full coverage & parity hardening**: remaining DBMSes, WAF
  fingerprinting, `--crawl`/`--forms`, parity test suite vs upstream.
- **vNext**: structured JSON/SARIF, embeddable library, optional TUI.

## Testing

```sh
cargo test --workspace          # unit + integration (mock HTTP server)
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --check
```

Integration tests spin up a local `wiremock` server emulating a vulnerable
endpoint per technique; no real host is ever contacted.

## License

GPL-2.0-or-later, matching sqlmap's license.
