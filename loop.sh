#!/usr/bin/env bash
set -euo pipefail

for v in 0.1 0.2 0.3 0.4 0.5 0.6 0.7; do
  # skip finished versions
  git rev-parse -q --verify "refs/tags/v$v" >/dev/null && continue

  claude -p "Read ROADMAP.md and PROGRESS.md. Implement v$v only.
  Write tests for its requirements. Never weaken or delete tests.
  Add short handoff notes to PROGRESS.md.
  If blocked or unsure about a requirement, write BLOCKED.md and stop." \
    --dangerously-skip-permissions --max-turns 150

  [ -f BLOCKED.md ] && exit 1
  cargo test --workspace
  cargo clippy --workspace --all-targets -- -D warnings
  cargo fmt --check
  git add -A
  git diff --cached --quiet || git commit -m "v$v"
  git tag "v$v"
done
