// Run inside the disposable receiver pod. Never accepts an external endpoint.
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";

const phase = process.argv[2];
assert.ok(["closed", "open", "rollback"].includes(phase));
const report = "customer_count_v1";
const analyst = "ci-canary-analyst";
const viewer = "ci-canary-viewer";

async function call(key, name, args = {}) {
  const response = await fetch("http://canary:8000/mcp", {
    method: "POST", signal: AbortSignal.timeout(10000),
    headers: {
      "content-type": "application/json", accept: "application/json, text/event-stream",
      ...(key ? { authorization: "Bearer " + key } : {}),
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
  });
  if (!key && response.status === 401) return;
  assert.equal(response.status, 200);
  const body = await response.text();
  const event = body.split("\n").find(line => line.startsWith("data:"));
  return JSON.parse(event ? event.slice(5) : body);
}

function denied(message) {
  assert.ok(message.result?.isError === true || (message.error && !message.result), "expected refusal");
  assert.doesNotMatch(JSON.stringify(message), /"accounts"|\brows\b|rowCount/);
}

const anonymous = await call(null, report);
if (anonymous !== undefined) denied(anonymous);
for (const key of [analyst, viewer]) {
  const identity = JSON.parse((await call(key, "whoami")).result.content[0].text);
  assert.equal(identity.role, key === analyst ? "analyst" : "public_viewer");
  assert.equal(identity.adhocSqlEnabled, false);
  const allowed = phase === "open" && key === analyst;
  assert.equal(identity.allowedTools.includes(report), allowed);
  assert.ok(!identity.allowedTools.includes("execute_analytical_sql"));
  denied(await call(key, "execute_analytical_sql", { query: "SELECT id FROM customers LIMIT 1" }));
  const msg = await call(key, report);
  if (!allowed) {
    denied(msg);
    continue;
  }
  assert.ok(!msg.result.isError);
  const result = JSON.parse(msg.result.content[0].text);
  assert.deepEqual(result.rows, [{ accounts: 5 }]);
  assert.equal(result.rowCount, 1);
  assert.match(result.requestId, /^req_/);
  writeFileSync("/tmp/canary-request", result.requestId);
}

const intents = readFileSync("/tmp/events", "utf8").trim().split("\n")
  .flatMap(line => JSON.parse(line).entries)
  .filter(e => e.status === "RELEASE_INTENT" && e.principal.startsWith("canary-"));
assert.equal(intents.length, phase === "closed" ? 0 : 1);
if (intents.length) {
  assert.equal(intents[0].requestId, readFileSync("/tmp/canary-request", "utf8"));
  assert.equal(intents[0].principal, "canary-analyst");
  assert.equal(intents[0].tool, report);
  assert.equal(intents[0].rowCount, 1);
}
console.log("Canary checks passed", phase, "release intents", intents.length);
