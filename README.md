# RSMap

A from-scratch **Rust port of [sqlmap](https://sqlmap.org/)** — aiming to be
**faster** (async concurrency, native binary), **lighter** (one ~6 MB static
binary, no Python runtime), and **better** (type-safe engine, reusable library,
clear module boundaries).

> ⚠️ **Authorized testing only.** RSMap finds SQL injection vulnerabilities.
> Use it solely against systems you own or are explicitly permitted to test.

## Status — v0.4: evasion & request realism

- Concurrent HTTP request engine; injection-point parsing from URL query,
  POST body, cookies, and raw request files (`-r`, Burp/log format).
- Four detection techniques — **boolean-based blind**, **error-based**,
  **UNION query**, **time-based blind** — plus active and passive DBMS
  fingerprinting.
- A data-retrieval engine and full **enumeration** (`--banner`,
  `--current-user`, `--current-db`, `--users`, `--dbs`, `--tables`,
  `--columns`, `--dump`, `--sql-query`, `--sql-shell`) across **MySQL/
  MariaDB, PostgreSQL, Microsoft SQL Server, Oracle and SQLite**.
- **Evasion & realism**: `--tamper` payload transforms (WAF bypass), a
  `--level`/`--risk` matrix (wider boundaries/places vs. riskier payloads),
  HTTP auth (`--auth-type basic|bearer`), anti-CSRF token handling
  (`--csrf-token`), forced HTTP/2 (`--http2`), and Tor routing (`--tor`).
- Drop-in sqlmap-style CLI flags, plus a `--output-format json` extra.

Every (DBMS × applicable technique) combination is independently verified
against a live target, not just the mock-oracle test suite — see
[PROGRESS.md](PROGRESS.md) for the verification matrix and the real bugs it
found and fixed. See [ROADMAP.md](ROADMAP.md) for what's not implemented yet.
See [BENCHMARKS.md](BENCHMARKS.md) for measured wall-time and memory vs
sqlmap on the testbox target.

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

# Evade a WAF, authenticate, and route over Tor
rsmap -u 'http://host/vuln.php?id=1' --batch \
      --tamper=space2comment,randomcase \
      --auth-type basic --auth-cred 'user:pass' --tor

# Test a CSRF-protected POST form (token re-read and resent each run)
rsmap -u 'http://host/account' --data 'email=a@b.c' --csrf-token csrf_token --batch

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

## Roadmap

See [ROADMAP.md](ROADMAP.md) for the full stage-by-stage plan to sqlmap
parity (v0.1 through vNext).

## Testing

```sh
cargo test --workspace          # unit + integration (mock HTTP server)
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --check
```

Integration tests spin up a local `wiremock` server emulating a vulnerable
endpoint per technique; no real host is ever contacted. See
[PROGRESS.md](PROGRESS.md) for the separate, one-off live-target
verification this suite can't do on its own (real DBMS quirks).

## Benchmarks

RSMap uses ~5-6x less peak memory than sqlmap and is faster on every
measured scenario but one (time-blind at `--threads 1`, where rsmap's
concurrency flips the result in its favor at `--threads 8`). See
[BENCHMARKS.md](BENCHMARKS.md) for the full methodology and per-scenario
numbers.

## License

GPL-2.0-or-later, matching sqlmap's license.
