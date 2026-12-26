#!/usr/bin/env bash
# Benchmark rsmap vs sqlmap: wall time + peak RSS, N runs per scenario,
# against the live testbox target. AUTHORIZED LOCAL TESTING ONLY.
set -euo pipefail
source "$(dirname "$0")/../bin/env.sh"
[ -x "$REPO/target/release/rsmap" ] || { echo "build rsmap first (bin/setup.sh)"; exit 1; }
command -v sqlmap >/dev/null || { echo "sqlmap not on PATH"; exit 1; }
curl -s -o /dev/null "$BASE/" || { echo "app not up (bin/start-app.sh)"; exit 1; }

RUNS="${1:-5}"
THREADS="${2:-1}"
RSMAP="$REPO/target/release/rsmap"
SQLMAP_OUT="$OUT/sqlmap"
BENCH_OUT="$OUT/bench"
mkdir -p "$BENCH_OUT"
CSV="$BENCH_OUT/results.csv"
echo "tool,scenario,run,wall_seconds,max_rss_kb,exit_code" > "$CSV"

# scenario name | rsmap args | sqlmap args (both share --batch; appended below)
scenarios=(
  "boolean-blind|-u $BASE/blind?id=1 --technique B --banner|-u $BASE/blind?id=1 --technique B"
  "error-based|-u $BASE/num?id=1 --technique E --banner|-u $BASE/num?id=1 --technique E"
  "union-enum|-u $BASE/num?id=1 --technique U --banner --current-user --current-db --dbs --tables -D shopdb --columns -T users --dump|-u $BASE/num?id=1 --technique U --dbs --tables -D shopdb --columns -T users --dump"
  "time-blind|-u $BASE/blind?id=1 --technique T --current-db|-u $BASE/blind?id=1 --technique T --current-db"
  "clean-target|-u $BASE/safe?id=1|-u $BASE/safe?id=1"
)

# $1=tool_path  $2=tool_label  $3=scenario  $4=run  $5...=args
run_one() {
  local tool="$1" label="$2" scenario="$3" run="$4"; shift 4
  local tf; tf="$(mktemp)"
  local rc=0
  /usr/bin/time -v "$tool" "$@" --batch > /dev/null 2> "$tf" || rc=$?
  local wall rss
  wall=$(grep -oP '(?<=Elapsed \(wall clock\) time \(h:mm:ss or m:ss\): ).*' "$tf")
  rss=$(grep -oP '(?<=Maximum resident set size \(kbytes\): ).*' "$tf")
  # normalize h:mm:ss or m:ss to seconds
  wall=$(awk -F: '{if(NF==3)print $1*3600+$2*60+$3; else print $1*60+$2}' <<<"$wall")
  echo "$label,$scenario,$run,$wall,$rss,$rc" >> "$CSV"
  rm -f "$tf"
}

for s in "${scenarios[@]}"; do
  name="${s%%|*}"; rest="${s#*|}"
  rargs="${rest%%|*}"; sargs="${rest#*|}"
  for i in $(seq 1 "$RUNS"); do
    # shellcheck disable=SC2086
    run_one "$RSMAP" rsmap "$name" "$i" $rargs --threads "$THREADS" --output-format json
    # shellcheck disable=SC2086
    run_one sqlmap sqlmap "$name" "$i" $sargs --threads "$THREADS" --flush-session -v0 --output-dir "$SQLMAP_OUT"
  done
  echo "done: $name"
done

awk -F, 'NR>1{
  key=$1"|"$2
  wall[key]=wall[key] "," $4
  rss[key]=rss[key] "," $5
}
END{
  printf "%-10s %-14s %10s %12s\n","tool","scenario","median_s","median_kb"
  for (k in wall) {
    split(k,p,"|")
    n=split(substr(wall[k],2),w,",")
    asort(w)
    med_w = (n%2) ? w[(n+1)/2] : (w[n/2]+w[n/2+1])/2
    split(substr(rss[k],2),r,",")
    asort(r)
    med_r = (n%2) ? r[(n+1)/2] : (r[n/2]+r[n/2+1])/2
    printf "%-10s %-14s %10.3f %12.0f\n", p[1], p[2], med_w, med_r
  }
}' "$CSV" | sort -k2,2 -k1,1

echo
echo "raw data: $CSV"
