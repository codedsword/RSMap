# Benchmarks: RSMap vs sqlmap

Measured with `testbox/compare/bench.sh` against the local testbox target
(`testbox/app/vuln_app.py` + MariaDB), 3 runs per scenario per tool, median
wall-clock time and peak RSS (`/usr/bin/time -v`). Each pass sets both
tools' own `--threads` flag, which bounds concurrent in-flight HTTP
requests (not OS/CPU parallelism).

- rsmap 0.3.0 (release build), sqlmap 1.10.12
- `bash testbox/compare/bench.sh 3 1` / `bash testbox/compare/bench.sh 3 8`
  (runs, threads)

## `--threads 1`

| scenario | tool | median wall (s) | median peak RSS (KB) | exit |
|---|---|---:|---:|---:|
| boolean-blind | rsmap | 0.68 | 9,772 | 0 |
| boolean-blind | sqlmap | 1.39 | 55,036 | 0 |
| error-based | rsmap | 0.04 | 10,040 | 0 |
| error-based | sqlmap | 2.07 | 55,960 | 0 |
| union-enum | rsmap | 0.20 | 10,088 | 0 |
| union-enum | sqlmap | 1.39 | 55,264 | 0 |
| time-blind | rsmap | 90.53 | 9,988 | 0 |
| time-blind | sqlmap | 67.35 | 55,876 | 0 |
| clean-target | rsmap | 0.81 | 9,832 | 1 |
| clean-target | sqlmap | 1.64 | 51,688 | 0 |

## `--threads 8`

| scenario | tool | median wall (s) | median peak RSS (KB) | exit |
|---|---|---:|---:|---:|
| boolean-blind | rsmap | 0.20 | 9,908 | 0 |
| boolean-blind | sqlmap | 1.39 | 55,088 | 0 |
| error-based | rsmap | 0.04 | 9,840 | 0 |
| error-based | sqlmap | 2.09 | 56,168 | 0 |
| union-enum | rsmap | 0.15 | 9,876 | 0 |
| union-enum | sqlmap | 1.38 | 55,432 | 0 |
| time-blind | rsmap | 35.18 | 9,952 | 0 |
| time-blind | sqlmap | 67.31 | 55,844 | 0 |
| clean-target | rsmap | 0.82 | 9,932 | 1 |
| clean-target | sqlmap | 1.65 | 51,404 | 0 |

## Reading these numbers

- **rsmap's concurrency scales; sqlmap's doesn't move in this suite.**
  Going from `--threads 1` to `--threads 8`, rsmap drops boolean-blind
  3.4x (0.68s → 0.20s), union-enum ~1.3x, and time-blind 2.6x
  (90.5s → 35.2s). sqlmap is flat across every scenario at both thread
  counts — its threading only kicks in once there's more than one
  independent unknown to resolve per request round, and these scenarios
  (single injection point, sequential char-by-char/bit bisection) don't
  give it that opportunity here.
- **time-blind flips with concurrency.** At `--threads 1` sqlmap was
  faster (67s vs rsmap's 90s) because rsmap's bisection issued more
  delayed requests serially. At `--threads 8` rsmap overtakes sqlmap
  (35s vs 67s) by running those delayed probes in parallel instead.
- **Memory: rsmap uses ~5-6x less peak RSS** than sqlmap's Python/CPython
  process across every scenario (~10 MB vs ~51-57 MB), unaffected by
  thread count.
- **Everywhere else, rsmap is already faster at `--threads 1`** (error-based,
  union-enum, clean-target's early-exit), and more threads only widens
  the gap.

Raw per-run data: `testbox/out/bench/results-threads1.csv`,
`testbox/out/bench/results-threads8.csv` (git-ignored — regenerate with
`bash testbox/compare/bench.sh 3 1` / `bash testbox/compare/bench.sh 3 8`,
requires the testbox target running — see `testbox/README.md`).
