# RSMap testbox — live vulnerable target + sqlmap parity harness

**AUTHORIZED LOCAL TESTING ONLY.** Everything here binds `127.0.0.1`. The web
app is deliberately injectable and the DB user is over-privileged. Do not expose
any of it. This directory is git-ignored and is **not** part of `cargo test`
(the Rust suite stays hermetic per the repo's `CLAUDE.md`).

## What it is

A real MySQL-backed target to prove RSMap's payloads work end-to-end against a
live back-end, and that its results match the original **sqlmap** one-to-one.

- **DB:** a private, user-owned **MariaDB** instance (own datadir, no sudo, no
  system service) on `127.0.0.1:13306`, seeded by `db/init.sql`
  (`shopdb`/`blogdb`, a `users` table with a NULL `bio` row, a `secrets` flag,
  extra DB accounts).
- **App:** `app/vuln_app.py` (stdlib `http.server` + PyMySQL) on
  `127.0.0.1:8888`. Endpoints cover every injection context RSMap handles:

  | Path | Context | Notes |
  |------|---------|-------|
  | `GET /num?id=1` | numeric GET | reflects rows, echoes DB errors — all techniques |
  | `GET /str?name=alice` | single-quote GET | string boundary |
  | `POST /login` (`user`) | POST body | |
  | `GET /pref` + `Cookie: uid=1` | cookie (PHP-like raw parse) | `--level 2` |
  | `GET /track` + `X-User-Id` | header | `--level 3` (see limitation) |
  | `GET /blind?id=1` | numeric, **no reflection, errors swallowed** | forces boolean/time |
  | `GET /safe?id=1` | parameterized | not vulnerable → exit 1 |

## Run it

```sh
bin/setup.sh        # once: venv+PyMySQL, (re)install sqlmap, cargo build --release
bin/start-db.sh     # init + launch MariaDB on :13306, seed
bin/start-app.sh    # launch vuln app on :8888
compare/matrix.sh   # run rsmap + sqlmap across the matrix, print PASS/FAIL
bin/stop-app.sh ; bin/stop-db.sh
```

`compare/diff.py` reads ground truth straight from the DB; a check PASSes only
when **rsmap == truth** and (where compared) **sqlmap == truth**, i.e. the two
tools agree. It covers detection + all four technique flags, DBMS fingerprint,
every enumeration flag (`--banner/--current-user/--current-db/--users/--dbs/
--tables/--columns/--dump/--sql-query`), each retrieval channel
(UNION/error/boolean/time), injection places (GET/POST/cookie/raw `-r`), and
exit codes (0/1/2).

## Result

24 checks, **0 FAIL**.

### Note: a gap this box found, now fixed

The box originally surfaced that **header injection (`-H`) was unimplemented**:
`crates/rsmap-core/src/parse.rs` built `Target.headers` from `-H` but never
created a `Parameter` with `Place::Header`, so header values were sent statically
and never tested, despite `model.rs`/`detect.rs` implying header support. This
was fixed by routing custom headers (both `-H` and raw-request-file headers)
into `Place::Header` params while keeping structural headers (Host, Content-Type,
…) static. Covered by unit tests in `parse.rs` and end-to-end tests
(`detects_header_injection_at_level_three`, `header_not_tested_below_level_three`)
in `tests/detection.rs`. `/track` now matches sqlmap.

## Benchmark (speed + footprint)

```sh
compare/bench.sh [N]   # default N=5 runs/scenario; needs db+app already up
```

Runs rsmap and sqlmap under `/usr/bin/time -v` across boolean-blind,
error-based, UNION-enum+dump, time-blind, and clean-target scenarios, and
prints median wall time + peak RSS per tool/scenario. Raw samples land in
`out/bench/results.csv`.

Measured locally (2 runs, this machine): rsmap starts near-instantly and
uses ~10 MB RSS vs sqlmap's ~55 MB (Python interpreter overhead), and wins
on error-based/UNION/boolean/clean-target wall time by 2–50x.

**time-blind** was the one weak spot: profiling (request-timestamp log in
the vuln app, counting which requests actually paid the full delay) showed
rsmap burning 32 delayed requests to read `current_db` ("shopdb", 6 chars,
`--technique T`) — 4 on a redundant extraction-time re-confirmation of a
delay detection had already proven twice, 5 on a `LENGTH()` search whose
exponential-growth phase paid a delay on *every* doubling step while still
under the true length, and 23 on bisecting each character's byte code over
the full 0–255 range with no prior. Fixed in `rsmap-core`:
- drop the redundant re-confirmation when extraction's `hint` already names
  a point detection just proved time-blind (`extract.rs::try_point`);
- flip `blind_length`'s search to ask `len<=bound` instead of `len>bound`,
  so the exponential-growth phase pays a delay on the one step that first
  contains the value instead of on every step before it;
- replace `blind_char_code`'s numeric bisection with a frequency-ordered
  candidate-set search (`extract.rs::frequency_order`): each step asks
  `IN (<less-likely half>)`, so a realistic (mostly lowercase
  identifier/text) byte is found mostly via cheap `false` answers instead
  of a 50/50 coin flip, with the same ≤8-step worst case as before.

That got rsmap to 90.5s (44% faster), still behind sqlmap's 67.4s. The
bigger find: `--threads` (semaphore-bounded concurrency already built into
`rsmap-http::Engine`) did **nothing** for extraction — every retrieval loop
(per-character, per-row, per-column) issued one request at a time no matter
what `--threads` was set to, so the flag only ever sped up detection's own
multi-boundary/multi-payload probing. Each character's search, each dumped
row, and each enumerated column is independent of the others, so
`extract.rs::retrieve_blind` and `enumerate.rs`'s list/column/dump loops now
fire them concurrently via `futures::join_all`, with the engine's existing
semaphore as the only concurrency cap — a no-op at the default `--threads 1`
(confirmed: still 90.5s there), real parallelism as soon as it's raised.

Net result on the same `current_db` read: **160.5s → 90.5s → 35.2s with
`--threads 8`** — 4.6x faster than the original, and ~1.9x faster than
sqlmap's 67.4s. `--dump` of a 4-row table was spot-checked at `--threads 8`
too: rows come back correct and in order (`join_all` preserves input order
regardless of completion order). RSS and the other scenarios are unaffected;
full parity matrix (24/24) and `cargo test --workspace` still pass at the
default thread count.

## Notes
- MariaDB runs with `--no-defaults` so it ignores any system `my.cnf`; the
  datadir lives in `mysql-data/` here.
- The app connects as `webapp` (granted `ALL ON *.*`) so `--users` can read
  `mysql.user`, mirroring a typical over-privileged web DB account.
- Error-based reads truncate ~32 chars on MySQL (same as sqlmap) — expected.
