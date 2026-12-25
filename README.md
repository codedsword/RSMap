# RSMap

A from-scratch **Rust port of [sqlmap](https://sqlmap.org/)** — aiming to be
**faster** (async concurrency, native binary), **lighter** (one ~6 MB static
binary, no Python runtime), and **better** (type-safe engine, reusable library,
clear module boundaries).

> ⚠️ **Authorized testing only.** RSMap finds SQL injection vulnerabilities.
> Use it solely against systems you own or are explicitly permitted to test.

## Status — v0.2: detection + enumeration/extraction

Implemented:

- Concurrent HTTP request engine (tokio + reqwest) with per-request timing,
  bounded concurrency, retries, timeout, proxy.
- Injection-point parsing from URL query, POST body, cookies, and raw request
  files (`-r`, Burp/log format).
- Four detection techniques: **boolean-based blind**, **error-based**,
  **UNION query**, and **time-based blind**.
- DBMS fingerprinting — MySQL/MariaDB payloads fully tuned; error-signature
  recognition for PostgreSQL, MSSQL, Oracle, SQLite, DB2, Firebird, Sybase.
- **Data-retrieval engine**: once a point is confirmed it reads arbitrary SQL
  scalars via the best available channel — UNION reflection, error-surfaced
  values, or a char-by-char binary search over boolean/time blind oracles.
- **Enumeration** (MySQL-first): `--banner`, `--current-user`, `--current-db`,
  `--users`, `--dbs`, `--tables`, `--columns`, `--dump` (with `-D`/`-T`/`-C`),
  a scalar `--sql-query`, and an interactive `--sql-shell`.
- Drop-in sqlmap-style CLI flags, plus a `--output-format json` extra.

Not yet implemented (see roadmap): more DBMS payload packs for enumeration,
tamper/evasion, file/OS access.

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
- **v0.2 — Enumeration/extraction** ✅ *(this release)*: banner, users, DBs,
  tables, columns, dump, `--sql-query`/`--sql-shell`; blind data-retrieval
  engine. (Enumeration is MySQL-first; other DBMS packs land with v0.3.)
- **v0.3 — DBMS breadth**: PostgreSQL, MSSQL, Oracle, SQLite payload packs.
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
