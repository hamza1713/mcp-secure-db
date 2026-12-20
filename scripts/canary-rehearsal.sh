#!/usr/bin/env bash
# Requires the synthetic receiver and test images installed by chart-rehearsal.sh.
set -euo pipefail
[[ "$GITHUB_ACTIONS" == true && "$(kubectl config current-context)" == kind-chart-testing ]]
policy=examples/policies/canary-demo.policy.yaml
chart=charts/mcp-secure-db
sed '/^templates:/,$d' "$policy" > "$RUNNER_TEMP/closed.yaml"
cat > "$RUNNER_TEMP/canary-values.yaml" <<'EOF'
fullnameOverride: canary
image:
  repository: mcp-secure-db
  tag: previous
  pullPolicy: Never
audit:
  persistence:
    enabled: true
  sink:
    type: webhook
secrets:
  values:
    MCP_SECURE_DB_API_KEYS: '[{"token":"ci-canary-analyst","principal":"canary-analyst","role":"analyst"},{"token":"ci-canary-viewer","principal":"canary-viewer","role":"public_viewer"}]'
    MCP_SECURE_DB_AUDIT_WEBHOOK_URL: http://receiver:9000
EOF
probe() {
  kubectl rollout status deployment/canary --timeout=180s
  kubectl exec -i receiver -- node --input-type=module - "$1" < scripts/canary-probe.mjs
  kubectl exec deployment/canary -- node dist/cli.js --verify-audit
}
revision() {
  kubectl get deployment canary -o json | jq -er '[.spec.template.spec.containers[0].image, .spec.template.metadata.annotations["checksum/policy"]] | join(" ")'
}
helm install canary "$chart" -f "$chart/ci/default-values.yaml" -f "$RUNNER_TEMP/canary-values.yaml" \
  --set-file policy.content="$RUNNER_TEMP/closed.yaml" --wait
baseline=$(revision)
[[ "$baseline" == "mcp-secure-db:previous $(sha256sum "$RUNNER_TEMP/closed.yaml" | cut -d' ' -f1)" ]]
probe closed
helm upgrade canary "$chart" --reuse-values --set image.tag=ci --set-file policy.content="$policy" --wait
[[ "$(revision)" == "mcp-secure-db:ci $(sha256sum "$policy" | cut -d' ' -f1)" ]]
probe open
start=$SECONDS
helm rollback canary 1 --wait --timeout 5m
[[ "$(revision)" == "$baseline" ]]
probe rollback
elapsed=$((SECONDS-start))
echo "Verified image and policy rollback in $elapsed seconds"
((elapsed <= 900))
