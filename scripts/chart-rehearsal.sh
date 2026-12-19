#!/usr/bin/env bash
# For the disposable kind cluster in CI only.
set -euo pipefail
[[ "$(kubectl config current-context)" == kind-chart-testing ]]
trap 'kubectl get pods -o wide; kubectl get endpointslices; kubectl logs rolling-test || true; kubectl logs durable-test || true' ERR
chart=charts/mcp-secure-db
image=(--set image.repository=mcp-secure-db --set image.tag=ci --set image.pullPolicy=Never)
helm install durable "$chart" "${image[@]}" -f "$chart/ci/default-values.yaml" \
  --set fullnameOverride=durable --set audit.persistence.enabled=true --wait
helm test durable
first=$(kubectl exec deployment/durable -- node -e 'console.log(JSON.parse(require("fs").readFileSync(process.env.MCP_SECURE_DB_AUDIT_PATH,"utf8").split("\n")[0]).id)')
[[ "$first" == audit_* ]]
kubectl rollout restart deployment/durable
kubectl rollout status deployment/durable --timeout=180s
helm test durable
kubectl exec deployment/durable -- node -e 'const rows=require("fs").readFileSync(process.env.MCP_SECURE_DB_AUDIT_PATH,"utf8").trim().split("\n").map(JSON.parse); if(rows[0].id!==process.argv[1] || rows.length<2) process.exit(1)' "$first"
kubectl exec deployment/durable -- node dist/cli.js --verify-audit

# Test receiver acknowledges only after writing the body. Its /tmp is disposable.
kubectl run receiver --image=mcp-secure-db:ci --image-pull-policy=Never --port=9000 --command -- node -e '
require("http").createServer((req,res)=>{
  let body=""; req.setEncoding("utf8"); req.on("data",s=>body+=s); req.on("end",()=>{
    require("fs").appendFileSync("/tmp/events",body+"\n",{flush:true});
    res.setHeader("x-mcp-audit-receipt", require("crypto").createHash("sha256").update(body).digest("hex"));
    res.end();
  });
}).listen(9000)'
kubectl expose pod receiver --port=9000
kubectl wait pod/receiver --for=condition=Ready --timeout=120s
cat > "$RUNNER_TEMP/remote.yaml" <<'EOF'
version: 1
roles:
  analyst:
    tables: [customers]
audit:
  fail_closed: true
  sinks:
    - type: webhook
EOF
helm install rolling "$chart" "${image[@]}" --set image.tag=previous -f "$chart/ci/multi-replica-values.yaml" \
  --set fullnameOverride=rolling --set audit.localEnabled=false --set audit.sink.type=webhook \
  --set-file policy.content="$RUNNER_TEMP/remote.yaml" \
  --set-string secrets.values.MCP_SECURE_DB_AUDIT_WEBHOOK_URL=http://receiver:9000 --wait
probe_replicas() {
  local pods
  pods=$(kubectl get pods -l app.kubernetes.io/instance=rolling -o json | jq -r '.items[] | select(.metadata.deletionTimestamp == null) | .metadata.name')
  local expected targets
  expected=$(sort <<< "$pods")
  [[ $(wc -l <<< "$expected") == 2 ]]
  for attempt in {1..30}; do
    targets=$(kubectl get endpointslices -l kubernetes.io/service-name=rolling -o json |
      jq -r '.items[].endpoints[] | select(.conditions.ready) | .targetRef.name' | sort -u)
    if [[ "$targets" == "$expected" ]]; then break; fi
    sleep 1
  done
  [[ "$targets" == "$expected" ]]
  for pod in $pods; do
    kubectl exec "$pod" -- node -e '
    fetch("http://127.0.0.1:8000/mcp",{method:"POST",headers:{"content-type":"application/json",accept:"application/json, text/event-stream",authorization:"Bearer ci-only-analyst-key"},
      body:JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"execute_analytical_sql",arguments:{query:"SELECT id FROM customers LIMIT 1"}}})})
      .then(r=>r.text()).then(t=>{if(!t.includes("rowCount")) throw Error(t)})'
  done
  kubectl exec receiver -- node -e '
    const ids=new Set(require("fs").readFileSync("/tmp/events","utf8").trim().split("\n").map(JSON.parse)
      .filter(b=>b.entries.some(e=>e.status==="RELEASE_INTENT")).map(b=>b.replicaId));
    if(ids.size<Number(process.argv[1])) throw Error("missing replica receipts")' "$1"
}
probe_replicas 2
helm test rolling
helm upgrade rolling "$chart" --reuse-values --set image.tag=ci --wait
kubectl rollout status deployment/rolling --timeout=180s
probe_replicas 4
helm test rolling
[[ "$(kubectl get deployment rolling -o jsonpath='{.spec.template.spec.containers[0].image}')" == mcp-secure-db:ci ]]
helm rollback rolling 1 --wait --timeout 5m
kubectl rollout status deployment/rolling --timeout=180s
[[ "$(kubectl get deployment rolling -o jsonpath='{.spec.template.spec.containers[0].image}')" == mcp-secure-db:previous ]]
probe_replicas 6
helm test rolling
