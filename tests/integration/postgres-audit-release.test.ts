import { createHash } from "node:crypto";
import { expect, it, vi } from "vitest";
import { createSecureMcpServer } from "../../src/index.js";
import { AuditLogger } from "../../src/database/audit.js";
import { resolvePolicyObject } from "../../src/policy/loader.js";
import { callTool } from "../helpers/local-oauth.js";

it("requires both the dedicated PostgreSQL writer and webhook before releasing SQL and template rows", async () => {
  const writer = new URL(process.env.PG_TEST_URL!);
  writer.username = "mcp_audit_writer";
  writer.password = "audit_fixture_only";
  const policy = resolvePolicyObject({
    version: 1,
    results: { max_bytes: 4096 },
    engine: { type: "postgres", connection_string_env: "PG_TEST_URL" },
    roles: { analyst: { pg_role: "mcp_support", tables: ["customers"] } },
    templates: [{ name: "customer_ids", description: "Customer IDs", allowed_roles: ["analyst"],
      sql: "SELECT id FROM customers LIMIT 1", parameters: {} }],
    audit: { fail_closed: true, sinks: [{ type: "postgres" }, { type: "webhook" }] },
  }, process.cwd());
  const audit = new AuditLogger({ enablePersistence: false });
  vi.stubEnv("MCP_SECURE_DB_API_KEYS", JSON.stringify([
    { token: "audit-fixture", role: "analyst", principal: "analyst@example.test" },
  ]));
  vi.stubEnv("MCP_SECURE_DB_AUDIT_DATABASE_URL", writer.toString());
  vi.stubEnv("MCP_SECURE_DB_AUDIT_WEBHOOK_URL", "https://audit.invalid");
  const original = globalThis.fetch;
  let accept = false;
  vi.stubGlobal("fetch", async (input: RequestInfo | URL, opts?: RequestInit) => {
    if (String(input) !== "https://audit.invalid") return original(input, opts);
    return new Response(null, { headers: accept ? {
      "x-mcp-audit-receipt": createHash("sha256").update(String(opts?.body)).digest("hex"),
    } : {} });
  });
  const inst = createSecureMcpServer({ policy, audit, oauth: null });
  try {
    for (const name of ["execute_analytical_sql", "customer_ids"]) {
      const run = () => callTool(inst, name, name === "customer_ids" ? {} :
        { query: "SELECT id FROM customers LIMIT 1" }, "audit-fixture");
      accept = false;
      const denied = await run();
      expect(denied.content[0].text).toContain("AuditUnavailable");
      expect(denied.isError).toBe(true);
      accept = true;
      await audit.flushDrivers();
      const result = await run();
      expect(result.isError ? result.content[0].text : "ok").toBe("ok");
      expect(JSON.parse(result.content[0].text).rows).toHaveLength(1);
    }
    expect(audit.getDriverStats().postgres.written).toBeGreaterThanOrEqual(4);
    await expect(inst.engine.executeQuery(
      "SELECT '" + "x".repeat(1500) + "' AS value FROM customers LIMIT 5", "analyst", "a"
    )).rejects.toThrow(/ResultTooLarge/);
  } finally {
    await inst.closeResources();
    await inst.engine.close();
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
  }
});
