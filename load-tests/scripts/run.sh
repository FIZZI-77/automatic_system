#!/usr/bin/env bash
set -euo pipefail

scenario="${1:-gateway}"
rates="${K6_RATES:-10}"
base_url="${BASE_URL:-http://localhost:8081}"

case "$scenario" in
  gateway) script=gateway/baseline.js ;;
  gateway-authenticated-read) script=gateway/authenticated-read.js ;;
  auth-login) script=auth/login.js ;;
  auth-refresh) script=auth/refresh.js ;;
  auth-refresh-replay) script=auth/refresh-replay.js ;;
  ticket-read) script=ticket/read.js ;;
  ticket-baseline) script=ticket/baseline.js ;;
  ticket-write) script=ticket/write.js ;;
  ticket-mixed) script=ticket/mixed.js ;;
  ticket-saturation) script=ticket/saturation.js ;;
  location) script=location/steady.js ;;
  dispatch-preview) script=dispatch/preview.js ;;
  analytics) script=analytics/queries.js ;;
  gateway-read-mix|full) script=full-system/mixed.js ;;
  gateway-parallel-reads|services-parallel) script=services/parallel-read.js ;;
  *) echo "unknown scenario: $scenario" >&2; exit 2 ;;
esac
case "$scenario" in
  location|ticket-write|ticket-mixed|ticket-saturation)
    [[ "${LOAD_TEST_ALLOW_DESTRUCTIVE:-}" == true ]] || { echo 'set LOAD_TEST_ALLOW_DESTRUCTIVE=true' >&2; exit 2; }
    [[ "$base_url" != *prod* ]] || { echo 'production target is forbidden' >&2; exit 2; }
    ;;
esac

run_id="$(date -u +%Y%m%dT%H%M%SZ)-$scenario"
raw="load-tests/results/raw/$run_id"
mkdir -p "$raw"
exit_code=0
BASE_URL="$base_url" K6_RATES="$rates" K6_RUN_ID="$run_id" K6_STAGES_PATH="$raw/stages.json" \
  k6 run --summary-export "$raw/k6.json" "load-tests/k6/$script" || exit_code=$?
printf '{"run_id":"%s","scenario":"%s","git_sha":"%s","base_url":"%s","rates":"%s","k6_exit_code":%d}\n' \
  "$run_id" "$scenario" "$(git rev-parse HEAD)" "$base_url" "$rates" "$exit_code" > "$raw/config.json"
echo "Raw result: $raw"
exit "$exit_code"
