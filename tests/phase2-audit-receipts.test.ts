import { createHash } from "node:crypto";
import { expect, it, vi } from "vitest";
import { createSecureMcpServer } from "../src/index.js";
import { AuditLogger } from "../src/database/audit.js";
import { WebhookAuditSink } from "../src/database/audit-sinks.js";
import { resolvePolicyObject } from "../src/policy/loader.js";
import { RateLimiter } from "../src/security/rate-limiter.js";
import { callTool } from "./helpers/local-oauth.js";

const intent = { principal: "alice", role: "analyst", query: "SELECT 1", rowCount: 1 };
it("refuses a deployment whose mounted policy omits the declared remote sink", () => {
  vi.stubEnv("MCP_SECURE_DB_REQUIRED_AUDIT_SINK", "postgres");
  try {
    expect(() => createSecureMcpServer()).toThrow(/matching fail-closed/);
  } finally {
    vi.unstubAllEnvs();
  }
});
function receipt(body: string, status = 200) {
  return new Response(null, { status, headers: {
    "x-mcp-audit-receipt": createHash("sha256").update(body).digest("hex"),
  } });
}

it("waits for every sink and rejects an unconfirmed batch without leaking driver details", async () => {
  const audit = new AuditLogger({ enablePersistence: false });
  await expect(audit.confirmRelease(intent)).rejects.toThrow(/missing mandatory/);
  let valid = false;
  for (const first of [true, false]) {
    audit.registerDriver(new WebhookAuditSink({
      url: "https://audit.invalid",
      fetchFn: async (_, opts) => receipt(String(opts?.body), first || valid ? 200 : 202),
    }));
  }
  await expect(audit.confirmRelease(intent)).rejects.toThrow(/AuditUnavailable/);
  expect(() => audit.assertWritable(true)).toThrow();
  valid = true;
  await audit.flushDrivers();
  await expect(audit.confirmRelease(intent)).resolves.toMatchObject({ status: "RELEASE_INTENT" });
  await audit.closeDrivers();
});

it("bounds waiting, denies a full queue and handles concurrent releases during recovery", async () => {
  const audit = new AuditLogger({ enablePersistence: false });
  let resume!: () => void;
  const gate = new Promise<void>((resolve) => { resume = resolve; });
  const seen: string[] = [];
  const sink = new WebhookAuditSink({
    url: "https://audit.invalid", maxQueueSize: 10,
    fetchFn: async (_, opts) => {
      await gate;
      const body = String(opts?.body);
      for (const entry of JSON.parse(body).entries) seen.push(entry.id);
      return receipt(body);
    },
  });
  audit.registerDriver(sink);
  await expect(audit.confirmRelease(intent, 10)).rejects.toThrow(/AuditUnavailable/);
  const pending = Array.from({ length: 9 }, () => audit.confirmRelease(intent));
  await expect(audit.confirmRelease(intent)).rejects.toThrow(/AuditUnavailable/);
  resume();
  const events = await Promise.all(pending);
  expect(seen.slice(1)).toEqual(events.map((event) => event.id));
  expect(sink.getStats()).toMatchObject({ healthy: true, queued: 0, written: 10 });
  await audit.closeDrivers();
});

it.each(["execute_analytical_sql", "customer_ids"])("withholds %s and charges only after confirmation", async (tool) => {
  const policy = resolvePolicyObject({
    version: 1, roles: { analyst: { tables: ["customers"] } },
    audit: { fail_closed: true, sinks: [{ type: "webhook", flush_interval_ms: 5000 }] },
    templates: [{ name: "customer_ids", description: "Customer IDs", allowed_roles: ["analyst"],
      sql: "SELECT id FROM customers LIMIT 1", parameters: {} }],
  }, process.cwd());
  const audit = new AuditLogger({ enablePersistence: false });
  const rateLimiter = new RateLimiter(policy.rateLimits);
  const charge = vi.spyOn(rateLimiter, "chargeReleasedRows");
  let valid = false;
  vi.stubEnv("MCP_SECURE_DB_AUDIT_WEBHOOK_URL", "https://audit.invalid");
  vi.stubEnv("MCP_SECURE_DB_REQUIRED_AUDIT_SINK", "webhook");
  const original = globalThis.fetch;
  vi.stubGlobal("fetch", async (input: RequestInfo | URL, opts?: RequestInit) => {
    if (String(input) !== "https://audit.invalid") return original(input, opts);
    return receipt(valid ? String(opts?.body) : "wrong batch");
  });
  const inst = createSecureMcpServer({ policy, audit, rateLimiter });
  const run = () => callTool(inst, tool, tool === "customer_ids" ? {} :
    { query: "SELECT id FROM customers LIMIT 1" }, "token-analyst-demo");
  const ready = () => inst.server.fetch(new Request("http://localhost/readyz"));
  try {
    const denied = await run();
    expect(denied.content[0].text).toContain("AuditUnavailable");
    expect(denied.isError).toBe(true);
    expect(charge).not.toHaveBeenCalled();
    expect((await ready()).status).toBe(503);
    valid = true;
    await audit.flushDrivers();
    expect((await ready()).status).toBe(200);
    const allowed = await run();
    expect(JSON.parse(allowed.content[0].text).rows).toHaveLength(1);
    expect(charge).toHaveBeenCalledTimes(1);
  } finally {
    await inst.closeResources();
    await inst.engine.close();
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
  }
});
