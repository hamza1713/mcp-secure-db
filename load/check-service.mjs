// Run inside each disposable gateway. A network error is never a passing denial.
import assert from "node:assert/strict";
import { setTimeout as sleep } from "node:timers/promises";

const base = "http://127.0.0.1:8000";
const [dependency, state] = process.argv.slice(2);
assert.ok(["redis", "postgres", "audit"].includes(dependency));
assert.ok(["down", "up"].includes(state));
const up = state === "up";

async function waitReady() {
  for (let i = 0; i < 40; i++) {
    const res = await fetch(base + "/readyz", { signal: AbortSignal.timeout(10000) });
    const body = await res.json();
    if (res.status === (up ? 200 : 503) &&
        (dependency !== "audit" || body.auditReady === up) &&
        (dependency !== "redis" || body.rateLimitStore.ok === up)) return;
    await sleep(500);
  }
  throw Error("Unexpected readiness during " + dependency + " " + state);
}

async function query(name, args) {
  const response = await fetch(base + "/mcp", {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream",
      authorization: "Bearer load-agent-1" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
    signal: AbortSignal.timeout(15000),
  });
  assert.equal(response.status, 200);
  const text = await response.text();
  const event = text.split("\n").find(line => line.startsWith("data:"));
  const { result } = JSON.parse(event ? event.slice(5) : text);
  const content = result.content[0].text;
  if (up) {
    assert.ok(!result.isError, content);
    const payload = JSON.parse(content);
    assert.ok(payload.rows.length > 0);
    assert.equal(payload.rowCount, payload.rows.length);
  } else {
    assert.equal(result.isError, true);
    assert.doesNotMatch(content, /"rows"|"rowCount"/);
    if (dependency === "audit") assert.match(content, /AuditUnavailable/);
  }
}

if (up) await waitReady();
await query("execute_analytical_sql", { query: "SELECT id FROM customers LIMIT 1" });
await waitReady();
await query("pg_customers_by_plan", { plan: "enterprise" });
assert.equal((await fetch(base + "/healthz")).status, 200);
console.log(dependency, state, "passed SQL, template, liveness and readiness checks");
