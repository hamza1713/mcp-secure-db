import { createHash } from "node:crypto";
import { expect, it, vi } from "vitest";
import { createSecureMcpServer } from "../src/index.js";
import { AuditLogger } from "../src/database/audit.js";
import { loadPolicyFromFile } from "../src/policy/loader.js";
import { callTool } from "./helpers/local-oauth.js";

it("restricts the synthetic canary to the analyst report and requires a receipt", async () => {
  const audit = new AuditLogger({ enablePersistence: false });
  const policy = loadPolicyFromFile("examples/policies/canary-demo.policy.yaml");
  let healthy = true;
  vi.stubEnv("MCP_SECURE_DB_AUDIT_WEBHOOK_URL", "https://audit.invalid");
  vi.stubGlobal("fetch", async (_: unknown, opts: RequestInit) => new Response(null, {
    headers: healthy ? { "x-mcp-audit-receipt": createHash("sha256").update(String(opts.body)).digest("hex") } : {},
  }));
  const app = createSecureMcpServer({ policy, audit });
  try {
    const report = "customer_count_v1";
    const analyst = "token-analyst-demo";
    expect((await callTool(app, report, {}, "token-viewer-demo")).isError).toBe(true);
    expect((await callTool(app, "execute_analytical_sql", {
      query: "SELECT id FROM customers LIMIT 1",
    }, analyst)).isError).toBe(true);
    const answer = await callTool(app, report, {}, analyst);
    expect(JSON.parse(answer.content[0].text).rows).toEqual([{ accounts: 5 }]);
    healthy = false;
    const denied = await callTool(app, report, {}, analyst);
    expect(denied.isError).toBe(true);
    expect(denied.content[0].text).toContain("AuditUnavailable");
  } finally {
    await app.closeResources();
    await app.engine.close();
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
  }
});
