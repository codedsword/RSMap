# Progress log

Detailed, version-by-version record of what shipped and how it was verified.
See [ROADMAP.md](ROADMAP.md) for what's planned; [README.md](README.md) for
the short current-status summary.

## v0.4 — Evasion & request realism

Transport- and payload-level features for getting past WAFs and for talking to
real, auth-/CSRF-protected apps. All six roadmap areas landed:

- **Tamper scripts** (`--tamper=name1,name2`): a transform subsystem in
  `rsmap-payloads/src/tamper.rs`, applied in one place — `DetectCtx::inject`,
  the single chokepoint every technique and the extraction engine already pass
  payloads through — so one hook covers detection *and* extraction. Transforms
  are deliberately **semantics-preserving** (they touch only the SQL body, not
  the boundary framing), which is what makes applying them globally safe:
  `randomcase` skips single-quoted literals and `space2comment` relies on the
  codebase's hex-encoding of string literals, so neither can corrupt the `>`
  binary-search payloads used for blind extraction. Ships `space2comment` and
  `randomcase`.
- **`--level`/`--risk` payload matrix**: `--level` now widens the
  injection-*boundary* set (1: numeric + single-quote; 2: + double-quote; 3+:
  + the two parenthesised contexts) in addition to the request places it
  already gated (1: GET/POST, 2: + Cookie, 3+: + Header). `--risk` continues to
  gate the noisier `OR`/`OR SLEEP` payloads (≥2). `Boundary` gained a
  `min_level`; `boundaries_for(level)` / `DetectCtx::boundaries()` do the
  filtering.
- **HTTP auth**: `--auth-type basic|bearer` + `--auth-cred`, applied to every
  request (baseline included) via reqwest's `basic_auth`/`bearer_auth`, so no
  base64 dependency.
- **Anti-CSRF**: `--csrf-token <field>` (+ optional `--csrf-url`) fetches the
  token over the engine's shared cookie jar — so it is bound to the same
  session — scrapes it from the page's `<input>`/`<meta>` (either attribute
  order, via `scrape_token`), and resends it as a *fixed*, never-tested
  parameter on every request (`Target::fixed`, a new never-probed parameter
  lane reusable for anything that must ride along untested).
- **HTTP/2**: `--http2` forces prior-knowledge h2 (needed for cleartext h2c);
  over TLS reqwest already negotiates h2 via ALPN, so the common case needed no
  flag.
- **Tor**: `--tor` (+ `--tor-port`, default 9050) routes through a
  `socks5h://127.0.0.1:PORT` proxy — reusing the existing `--proxy` plumbing
  and `socks5h` so DNS (incl. `.onion`) resolves through Tor. `--tor` overrides
  `--proxy` with a warning. Added reqwest's `socks` feature.

**Gate:** 83 tests (up from 68) — new unit tests cover tamper transforms and
chaining, the boundary/level matrix, CSRF scraping (both attribute orders +
absent), and CLI parsing of `--tamper`/`--auth-*`/`--tor`. `cargo clippy
--workspace --all-targets -- -D warnings` clean, `cargo fmt --check` clean.

**Deferred, acknowledged not "parity" with sqlmap:** the tamper library is two
scripts, not sqlmap's ~60 (the subsystem is the deliverable; more scripts are
additive — and operator-rewriting ones like `equaltolike` would need to be
scoped to detection-only payloads first, since they'd corrupt blind-extraction
comparisons); auth covers basic + bearer only (digest/NTLM need extra crates);
the CSRF token is fetched once, not refreshed per request, so a target that
rotates strictly single-use tokens isn't handled (see the `shortcut:` note in
`main.rs`); `--level`/`--risk` widen boundaries/places/payload-riskiness but
are still coarser than sqlmap's full per-level payload-count scaling; no WAF
*fingerprinting* yet (that's v0.7).

## v0.3 — DBMS breadth

Per-DBMS payload packs in `rsmap-payloads/src/dialect.rs`, extending every
retrieval channel beyond MySQL:

- **Active DBMS fingerprinting** for MySQL, PostgreSQL, MSSQL, Oracle and
  SQLite (a function/pseudo-column unique to each back-end), not just
  passive error-text matching, so a point with no recognizable error text
  still gets identified instead of silently defaulting to MySQL's dialect.
- **Error-based extraction** for PostgreSQL/MSSQL/Oracle (CAST/CONVERT/
  TO_NUMBER failures that echo the value), alongside MySQL's existing
  extractvalue/updatexml pack.
- **Time-based blind**: inline conditional sleep for PostgreSQL (`pg_sleep`)
  and Oracle (`DBMS_PIPE.RECEIVE_MESSAGE`); MSSQL via a stacked `;IF (cond)
  WAITFOR DELAY` (the one piece of the reserved stacked-queries technique
  pulled forward for this). SQLite has no sleep primitive at all, inline or
  stacked.
- **Enumeration**: per-DBMS catalogs/pagination/string functions
  (`information_schema` vs. `all_tab_columns` vs. `pragma_table_info`, etc.).

### Verification

Live Docker targets, not just the `wiremock` mock-oracle test suite: MySQL
8.0, PostgreSQL 16, MSSQL 2022, Oracle 23ai Free, SQLite 3.46, each with a
real intentionally-vulnerable app. Every (DBMS × applicable technique) cell
run independently, in isolation, confirmed byte-for-byte against seeded
ground truth for full detection *and* extraction (banner, current-db/user,
columns, a full table dump) — including the slow full columns+dump path for
every time-based cell, not just a quick scalar:

| | boolean-blind | UNION | error-based | time-based (full dump) |
|---|---|---|---|---|
| MySQL | ✅ | ✅ | ✅ | ✅ |
| PostgreSQL | ✅ | ✅ | ✅ | ✅ |
| MSSQL | ✅ | ✅ | ✅ | ✅ |
| Oracle | ✅ | ✅ | ✅ | ✅ |
| SQLite | ✅ | ✅ | N/A | N/A |

SQLite's two N/A cells are confirmed engine incapabilities, not untested
gaps: its errors don't echo subquery results (no error-based channel), and
it has no sleep function at all, inline or stacked (no time-based channel).

### Bugs found and fixed by this live verification

Nine real per-DBMS bugs, every one invisible to the mock-oracle suite alone:

1. PostgreSQL's and MSSQL's `cond_sleep` built invalid SQL (`AND <integer>`
   — neither engine coerces int to bool).
2. Error-based multi-column dumps truncated on a stray `~` inside the row
   separator (`~|~`).
3. A MySQL fingerprint probe (`/*!NNNNN*/` version-comment) was a universal
   false positive: every mainstream engine treats `/* */` as a plain
   comment, so it "confirmed MySQL" on anything.
4. UNION/error retrieval used a hardcoded MySQL-style `0x...` hex literal,
   misread as PostgreSQL 16's new hex-*integer*-literal syntax (not a byte
   string), and a 3-argument `CONCAT` invalid on Oracle (2-arg only there).
5. `find_union` and the UNION detection probe had a false positive: an
   engine that echoes a rejected literal back in its own error text
   (confirmed live on PostgreSQL) looked like a genuine reflection.
6. Detection's error-based and time-based probes were hardcoded to MySQL
   payloads only, so non-MySQL targets could never be *detected* via those
   techniques at all — only extracted from once confirmed some other way.
7. `confirm_error` accepted any recognized DBMS error as proof the channel
   works, not proof it could leak the targeted value — a wrong boundary's
   unrelated syntax error could falsely confirm an unusable channel.
8. Oracle's own `ORA-01722` message contains a stray `~` in its generic
   phrasing, colliding with the value-wrap marker; switched to a
   distinctive 6-character literal mark for every back-end but MySQL.
9. PostgreSQL's `LENGTH`/`SUBSTRING`, and MSSQL's `SUBSTRING` specifically
   (unlike its own `LEN`), have no numeric overload, so a row count read
   through the blind channel errored outright.

Also hardened time-based extraction generally: one retry (OR-confirmed) per
per-bit read, since a target's own conditional-sleep implementation can
under-deliver a multi-second delay under load — reproduced live on MSSQL's
`WAITFOR DELAY` under this sandbox's container CPU scheduling, confirmed
independent of this codebase via Microsoft's own `sqlcmd`.

**Gate:** 68 tests (up from the prior suite), `cargo clippy --workspace
--all-targets -- -D warnings` clean, `cargo fmt --check` clean.

**Not covered here, acknowledged not "parity" with sqlmap:** payload
diversity per technique is far narrower than sqlmap's XML payload files;
`--level`/`--risk` gating is coarse, not a scaled matrix; no tamper/WAF
evasion; no session persistence/resume; blind extraction is Latin-1/ASCII
only; no stacked-query exploitation beyond the one MSSQL WAITFOR hack; no
`--search`/`--exclude-sysdbs`/privilege enumeration; no file/OS access. See
[ROADMAP.md](ROADMAP.md).

## v0.2 — Enumeration/extraction

`--banner`, `--current-user`, `--current-db`, `--users`, `--dbs`, `--tables`,
`--columns`, `--dump` (with `-D`/`-T`/`-C`), a scalar `--sql-query`, and an
interactive `--sql-shell`; blind data-retrieval engine (UNION reflection,
error-surfaced values, char-by-char binary search over boolean/time blind
oracles). MySQL-first — other back-ends landed in v0.3.

## v0.1 — Detection core

Concurrent HTTP request engine; injection-point parsing from URL query, POST
body, cookies and raw request files; four detection techniques (boolean-
based blind, error-based, UNION query, time-based blind); DBMS fingerprint
via passive error-signature recognition.
