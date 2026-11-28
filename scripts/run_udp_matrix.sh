#!/usr/bin/env bash
set -u

usage() {
  cat >&2 <<'EOF'
Usage: run_udp_matrix.sh OUTPUT_PREFIX ECHO_HOST PORT REPEATS LABEL=PROXY [LABEL=PROXY ...]

Example:
  run_udp_matrix.sh /tmp/udp-matrix-tcp 216.236.6.149 9999 3 \
    old=127.0.0.1:1080 tcp_shadow=127.0.0.1:11080
EOF
  exit 2
}

[[ $# -ge 5 ]] || usage

out_prefix=$1
echo_host=$2
echo_port=$3
repeats=$4
shift 4

[[ $repeats =~ ^[1-9][0-9]*$ ]] || usage
[[ -x /usr/local/bin/udp-bench-v2 ]] || {
  echo "udp-bench-v2 is missing" >&2
  exit 1
}

stamp=$(date -u +%Y%m%dT%H%M%SZ)
out="${out_prefix}-${stamp}.jsonl"
progress="${out_prefix}-progress-${stamp}.log"

run_case() {
  local label=$1
  local proxy=$2
  local scenario=$3
  local repeat=$4
  local seconds=$5
  local rate=$6
  local streams=$7

  printf '{"event":"start","label":"%s","scenario":"%s","repeat":%d,"seconds":%s,"rate":%s,"streams":%d,"time":"%s"}\n' \
    "$label" "$scenario" "$repeat" "$seconds" "$rate" "$streams" "$(date -u +%FT%TZ)" >>"$progress"

  local started
  started=$(date +%s%3N)
  local rc=0
  local result_file
  result_file=$(mktemp)
  /usr/local/bin/udp-bench-v2 \
    -target "${echo_host}:${echo_port}" \
    -proxy "$proxy" \
    -seconds "$seconds" \
    -rate "$rate" \
    -streams "$streams" \
    -size 200 >"$result_file" 2>>"$progress" || rc=$?
  python3 - "$result_file" "$label" "$scenario" "$repeat" >>"$out" <<'PY'
import json
import sys

path, label, scenario, repeat = sys.argv[1:]
with open(path, encoding="utf-8") as stream:
    record = json.load(stream)
record["label"] = label
record["scenario"] = scenario
record["repeat"] = int(repeat)
print(json.dumps(record, separators=(",", ":")))
PY
  rm -f "$result_file"
  local elapsed=$(( $(date +%s%3N) - started ))

  printf '{"event":"end","label":"%s","scenario":"%s","repeat":%d,"status":%d,"elapsed_ms":%d,"time":"%s"}\n' \
    "$label" "$scenario" "$repeat" "$rc" "$elapsed" "$(date -u +%FT%TZ)" >>"$progress"
}

printf '{"event":"start","output":"%s","progress":"%s","repeat_count":%d,"time":"%s"}\n' \
  "$out" "$progress" "$repeats" "$(date -u +%FT%TZ)" >>"$progress"

for repeat in $(seq 1 "$repeats"); do
  for label_proxy in "$@"; do
    label=${label_proxy%%=*}
    proxy=${label_proxy#*=}
    if [[ -z "$label" || "$proxy" == "$label_proxy" || -z "$proxy" ]]; then
      echo "invalid LABEL=PROXY argument: $label_proxy" >&2
      exit 2
    fi
    run_case "$label" "$proxy" low_20pps_300s "$repeat" 300 20 1
    run_case "$label" "$proxy" high_60pps_60s "$repeat" 60 60 1
    run_case "$label" "$proxy" concurrent_3x20pps_60s "$repeat" 60 20 3
  done
done

printf '{"event":"complete","output":"%s","time":"%s"}\n' "$out" "$(date -u +%FT%TZ)" >>"$progress"
printf '%s\n' "$out"
