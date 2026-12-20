// k6 load test for the mcp-secure-db gateway.
//
// Scenarios (choose with -e SCENARIO=...):
//   templates  parameterized template tools only (the locked-down production path)
//   adhoc      validated ad-hoc SQL only (parser + validator + database)
//   denials    requests that must be refused (destructive SQL, unauthorized tools)
//   mixed      a realistic mix of the three
//   smoke      a short, low-rate mixed run for CI
//
// Other settings: RATE (requests per second), DURATION (e.g. 60s), P95_MS
// (latency threshold), BASE_URL, API_KEYS (comma-separated), RESULT_FILE (summary JSON path).
//
// Each request is one stateless JSON-RPC POST to /mcp, the same call an MCP
// client sends for tools/call.

import http from "k6/http";
import { check } from "k6";
import { Trend, Counter } from "k6/metrics";

const BASE_URL = __ENV.BASE_URL || "http://127.0.0.1:18080";
// One key per simulated agent; each VU uses one key, so load spreads across
// principals the way separate agents would (each has its own rate limit).
const API_KEYS = (__ENV.API_KEYS || "load-agent-1,load-agent-2,load-agent-3,load-agent-4,load-agent-5,load-agent-6,load-agent-7,load-agent-8").split(",");
const SCENARIO = __ENV.SCENARIO || "mixed";
const IS_SMOKE = SCENARIO === "smoke";
const RATE = Number(__ENV.RATE || (IS_SMOKE ? 20 : 100));
const DURATION = __ENV.DURATION || (IS_SMOKE ? "20s" : "60s");
const P95_MS = Number(__ENV.P95_MS || (IS_SMOKE ? 2000 : 500));
const RECONCILE = __ENV.RECONCILE === "true";

const allowedLatency = new Trend("gateway_allowed_latency", true);
const deniedLatency = new Trend("gateway_denied_latency", true);
const wrongOutcome = new Counter("gateway_wrong_outcome");
const confirmed = new Counter("gateway_confirmed");
const refused = new Counter("gateway_refused");

export const options = {
  discardResponseBodies: false,
  scenarios: {
    load: {
      executor: "constant-arrival-rate",
      rate: RATE,
      timeUnit: "1s",
      duration: DURATION,
      // Reserve a full second of concurrent starts for the receipt drill.
      // Growing the pool only after saturation can lose scheduled iterations.
      preAllocatedVUs: Math.max(10, Math.ceil(RECONCILE ? RATE : RATE / 4)),
      maxVUs: Math.max(50, RATE * 2),
    },
  },
  thresholds: {
    ...(RECONCILE ? { dropped_iterations: ["count<1"] } : {}),
    http_req_failed: ["rate<0.01"],
    checks: ["rate>0.99"],
    gateway_wrong_outcome: ["count<1"],
    http_req_duration: [`p(95)<${P95_MS}`],
  },
};

const PLANS = ["starter", "pro", "enterprise"];
const ADHOC = [
  "SELECT id, name, plan FROM customers ORDER BY id LIMIT 20",
  "SELECT plan, COUNT(*) AS n FROM customers GROUP BY plan",
  "SELECT endpoint, SUM(request_count) AS total FROM api_usage GROUP BY endpoint ORDER BY total DESC LIMIT 10",
  "SELECT c.name, SUM(u.compute_ms) AS compute FROM customers c JOIN api_usage u ON c.id = u.customer_id GROUP BY c.name ORDER BY compute DESC LIMIT 10",
];
const DENIED = [
  { name: "execute_analytical_sql", arguments: { query: "DROP TABLE customers" } },
  { name: "execute_analytical_sql", arguments: { query: "SELECT billing_email FROM customers" } },
  { name: "execute_analytical_sql", arguments: { query: "SELECT 1; DELETE FROM customers" } },
  { name: "get_security_audit_log", arguments: {} },
];

const pick = (list) => list[Math.floor(Math.random() * list.length)];

function call(tool) {
  return http.post(
    `${BASE_URL}/mcp`,
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: tool }),
    {
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        authorization: `Bearer ${API_KEYS[(__VU - 1) % API_KEYS.length]}`,
      },
      tags: { tool: tool.name },
    }
  );
}

function isToolError(body) {
  return /"isError"\s*:\s*true/.test(body || "");
}

function expectAllowed(tool) {
  const res = call(tool);
  const ok = check(res, {
    "allowed: HTTP 200": (r) => r.status === 200,
    "allowed: tool succeeded": (r) => !isToolError(r.body) && /rowCount/.test(r.body || ""),
  });
  if (ok && RECONCILE) {
    const event = res.body.split("\n").find(line => line.startsWith("data:"));
    const message = JSON.parse(event ? event.slice(5) : res.body);
    const payload = JSON.parse(message.result.content[0].text);
    if (!payload.requestId || !Array.isArray(payload.rows) || payload.rows.length !== payload.rowCount) {
      wrongOutcome.add(1);
    } else {
      confirmed.add(1);
      console.log("receipt=" + payload.requestId + ":" + payload.rowCount);
    }
  }
  if (!ok) {
    wrongOutcome.add(1);
    if (__ENV.DEBUG_FAILURES) console.warn(`unexpected result (${res.status}): ${String(res.body).slice(0, 300)}`);
  }
  allowedLatency.add(res.timings.duration);
}

function expectDenied(tool) {
  const res = call(tool);
  const ok = check(res, {
    "denied: HTTP 200": (r) => r.status === 200,
    "denied: tool refused": (r) => isToolError(r.body) || /"error"/.test(r.body || ""),
  });
  if (!ok) wrongOutcome.add(1);
  else if (RECONCILE) refused.add(1);
  deniedLatency.add(res.timings.duration);
}

const template = () =>
  Math.random() < 0.5
    ? { name: "pg_customers_by_plan", arguments: { plan: pick(PLANS) } }
    : { name: "pg_endpoint_usage_metrics", arguments: { min_compute_ms: 0 } };
const adhoc = () => ({ name: "execute_analytical_sql", arguments: { query: pick(ADHOC) } });

export default function () {
  if (SCENARIO === "templates") return expectAllowed(template());
  if (SCENARIO === "adhoc") return expectAllowed(adhoc());
  if (SCENARIO === "denials") return expectDenied(pick(DENIED));
  // mixed / smoke: 70% templates, 20% ad-hoc SQL, 10% requests that must be refused
  const r = Math.random();
  if (r < 0.7) return expectAllowed(template());
  if (r < 0.9) return expectAllowed(adhoc());
  return expectDenied(pick(DENIED));
}

export function handleSummary(data) {
  const m = data.metrics;
  const val = (name, key) => (m[name] && m[name].values ? m[name].values[key] : null);
  const summary = {
    scenario: SCENARIO,
    targetRatePerSecond: RATE,
    duration: DURATION,
    requests: val("http_reqs", "count"),
    confirmed: val("gateway_confirmed", "count") || 0,
    refused: val("gateway_refused", "count") || 0,
    achievedRatePerSecond: val("http_reqs", "rate"),
    httpFailedRate: val("http_req_failed", "rate"),
    checksPassedRate: val("checks", "rate"),
    wrongOutcomes: val("gateway_wrong_outcome", "count") || 0,
    latencyMs: {
      p50: val("http_req_duration", "med"),
      p90: val("http_req_duration", "p(90)"),
      p95: val("http_req_duration", "p(95)"),
      max: val("http_req_duration", "max"),
    },
    allowedP95Ms: val("gateway_allowed_latency", "p(95)"),
    deniedP95Ms: val("gateway_denied_latency", "p(95)"),
    droppedIterations: val("dropped_iterations", "count") || 0,
    thresholdsPassed: Object.values(m).every((x) => !x.thresholds || Object.values(x.thresholds).every((t) => t.ok)),
  };
  const out = { stdout: JSON.stringify(summary, null, 2) + "\n" };
  if (__ENV.RESULT_FILE) out[__ENV.RESULT_FILE] = JSON.stringify(summary, null, 2) + "\n";
  return out;
}
