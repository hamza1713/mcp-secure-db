#!/usr/bin/env bash
# Isolated GitHub Actions service containers only.
set -euo pipefail
[[ "$GITHUB_ACTIONS" == true && -n "$PG_CONTAINER" && -n "$REDIS_CONTAINER" ]]
pg() { docker exec "$PG_CONTAINER" "$@"; }
pg pg_dump -U postgres -Fc -n mcp_audit -f /tmp/audit.dump mcp_analytics
pg createdb -U postgres restored
pg pg_restore -U postgres --exit-on-error -d restored /tmp/audit.dump
for db in mcp_analytics restored; do
  pg psql -XAt -v ON_ERROR_STOP=1 -U postgres -d "$db" \
    -c "SELECT row_to_json(a) FROM mcp_audit.audit_log a ORDER BY id" > "$RUNNER_TEMP/$db.jsonl"
done
test -s "$RUNNER_TEMP/restored.jsonl"
cmp "$RUNNER_TEMP/mcp_analytics.jsonl" "$RUNNER_TEMP/restored.jsonl"

# Copy a binary snapshot to a different container without publishing a port.
docker exec "$REDIS_CONTAINER" redis-cli SET drill:balance 17 EX 300
docker exec "$REDIS_CONTAINER" redis-cli SAVE
target=$(docker create --network none redis:7-alpine)
trap 'docker rm -fv "$target"' EXIT
docker cp "$REDIS_CONTAINER:/data/dump.rdb" "$RUNNER_TEMP/dump.rdb"
docker cp "$RUNNER_TEMP/dump.rdb" "$target:/data/dump.rdb"
docker start "$target"
for i in {1..30}; do
  if [[ "$(docker exec "$target" redis-cli GET drill:balance)" == 17 ]]; then
    ttl=$(docker exec "$target" redis-cli TTL drill:balance)
    (( ttl > 0 && ttl <= 300 ))
    exit 0
  fi
  sleep 1
done
exit 1
