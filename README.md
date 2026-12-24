# RSMap

A from-scratch **Rust port of [sqlmap](https://sqlmap.org/)** — aiming to be
**faster** (async concurrency, native binary), **lighter** (one ~6 MB static
binary, no Python runtime), and **better** (type-safe engine, reusable library,
clear module boundaries).

> ⚠️ **Authorized testing only.** RSMap finds SQL injection vulnerabilities.
> Use it solely against systems you own or are explicitly permitted to test.

## Status — v0.1: detection core

Implemented:

- Concurrent HTTP request engine (tokio + reqwest) with per-request timing,
  bounded concurrency, retries, timeout, proxy.
- Injection-point parsing from URL query, POST body, cookies, and raw request
  files (`-r`, Burp/log format).
- Four detection techniques: **boolean-based blind**, **error-based**,
  **UNION query**, and **time-based blind**.
- DBMS fingerprinting — MySQL/MariaDB payloads fully tuned; error-signature
  recognition for PostgreSQL, MSSQL, Oracle, SQLite, DB2, Firebird, Sybase.
- Drop-in sqlmap-style CLI flags, plus a `--output-format json` extra.

Not yet implemented (see roadmap): data extraction, more DBMS payload packs,
tamper/evasion, file/OS access.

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
```

Exit code: `0` if an injection point is found, `1` if clean, `2` on usage error.

## Architecture

A Cargo workspace; the engine is a library so the CLI stays a thin shell.

| Crate            | Role                                                        |
|------------------|-------------------------------------------------------------|
| `rsmap-cli`      | `rsmap` binary: arg parsing (clap), orchestration, output   |
| `rsmap-core`     | engine: model, techniques, fingerprint, detection orchestration |
| `rsmap-http`     | request engine over reqwest; timing & page signatures       |
| `rsmap-payloads` | `Dbms`/`Technique` enums, payload templates, error signatures |

## Roadmap to full sqlmap parity

- **v0.1 — Detection core** ✅ *(this release)*
- **v0.2 — Enumeration/extraction**: banner, users, DBs, tables, columns, dump,
  `--sql-query`/`--sql-shell`; blind data-retrieval engine.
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
