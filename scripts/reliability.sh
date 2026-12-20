#!/usr/bin/env bash
# Operates only on this run's isolated Compose project and synthetic credentials.
set -euo pipefail
[[ "$GITHUB_ACTIONS" == true && "$COMPOSE_PROJECT_NAME" == phase2-reliability ]]
[[ "$COMPOSE_FILE" == docker-compose.load.yml:load/compose.reliability.yaml ]]
export LC_ALL=C
mkdir -p bench/load
cp load/policy.load.yaml load/policy.reliability.yaml
cat >> load/policy.reliability.yaml <<'EOF'

audit:
  fail_closed: true
  sinks:
    - type: postgres
EOF
docker compose up --build -d --wait --wait-timeout 180
audit_sql() {
  docker compose exec -T audit psql -XAt -U postgres -d receipts -v ON_ERROR_STOP=1 -c "$1"
}
docker compose --profile k6 run --rm --no-deps --user "$(id -u):$(id -g)" k6 run --quiet \
  --console-output=/results/confirmations.log -e RECONCILE=true -e SCENARIO=mixed \
  -e RATE=20 -e DURATION=5m -e P95_MS=750 -e RESULT_FILE=/results/reliability.json /scripts/gateway.js
summary=bench/load/reliability.json
jq -e '.requests >= 6000 and .confirmed > 0 and .refused > 0 and (.confirmed + .refused == .requests) and .droppedIterations == 0 and
  .wrongOutcomes == 0 and .httpFailedRate == 0 and .checksPassedRate == 1 and .thresholdsPassed' "$summary"
grep -oE 'receipt=req_[a-z0-9]+_[0-9a-f]+:[0-9]+' bench/load/confirmations.log | cut -d= -f2 | sort > "$RUNNER_TEMP/returned"
audit_sql "SELECT (payload->>'requestId') || ':' || row_count FROM mcp_audit.audit_log WHERE status='RELEASE_INTENT'" |
  sort > "$RUNNER_TEMP/stored"
count=$(jq .confirmed "$summary")
[[ $(wc -l < "$RUNNER_TEMP/returned") == "$count" ]]
[[ $(cut -d: -f1 "$RUNNER_TEMP/returned" | sort -u | wc -l) == "$count" ]]
cmp "$RUNNER_TEMP/returned" "$RUNNER_TEMP/stored"
[[ $(audit_sql "SELECT count(DISTINCT replica_id) FROM mcp_audit.audit_log WHERE status='RELEASE_INTENT'") == 2 ]]
echo "Matched $count request IDs and row counts across both replicas" | tee bench/load/recovery.log

probe() {
  for gateway in gateway-a gateway-b; do
    echo "$gateway $1 $2"
    docker compose exec -T "$gateway" node /app/load/check-service.mjs "$1" "$2"
  done
}
for service in redis postgres audit; do
  docker compose stop "$service"
  probe "$service" down | tee -a bench/load/recovery.log
  docker compose start "$service"
  probe "$service" up | tee -a bench/load/recovery.log
done
# Match every local event, including failed calls and retried audit writes,
# after allowing the asynchronous non-release records to drain.
for gateway in gateway-a gateway-b; do
  docker compose exec -T "$gateway" node dist/cli.js --verify-audit --include-rotated
  docker compose exec -T "$gateway" node -e '
    const fs=require("fs");
    for (const name of fs.readdirSync("/app/data").filter(n=>/^audit\.jsonl(\.seg-\d+)?$/.test(n))) {
      for(const line of fs.readFileSync("/app/data/"+name,"utf8").trim().split("\n")) {
        const entry=JSON.parse(line);
        console.log(entry.id+":"+entry.entryHash);
      }
    }'
done > "$RUNNER_TEMP/local-events"
grep '^audit_' "$RUNNER_TEMP/local-events" | sort > "$RUNNER_TEMP/local-ids"
test -s "$RUNNER_TEMP/local-ids"
for i in {1..30}; do
  audit_sql "SELECT id || ':' || entry_hash FROM mcp_audit.audit_log" | sort > "$RUNNER_TEMP/remote-ids"
  if cmp -s "$RUNNER_TEMP/local-ids" "$RUNNER_TEMP/remote-ids"; then
    echo "Reconciled $(wc -l < "$RUNNER_TEMP/remote-ids") audit IDs and hashes after recovery" | tee -a bench/load/recovery.log
    exit 0
  fi
  sleep 1
done
echo "Audit records did not reconcile" >&2
exit 1
