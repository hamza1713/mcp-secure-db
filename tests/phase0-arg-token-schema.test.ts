/**
 * Phase 0 / Sprint 1: Hide deprecated `token` tool schema argument when OAuth is
 * active or NODE_ENV=production (unless MCP_SECURE_DB_ALLOW_ARG_TOKEN=true).
 */
import { describe, it, expect, afterEach } from "vitest";
import { isArgTokenEnabled } from "../src/security/rbac.js";
import { resolvePolicyObject } from "../src/policy/loader.js";
import { createSecureMcpServer, type SecureMcpServerInstance } from "../src/server.js";
import { AuditLogger } from "../src/database/audit.js";
import { startLocalOAuth, type LocalOAuth } from "./helpers/local-oauth.js";

async function listToolsRaw(instance: SecureMcpServerInstance, authToken?: string) {
  const res = await instance.server.fetch(
    new Request("http://localhost/mcp", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        ...(authToken ? { authorization: `Bearer ${authToken}` } : {}),
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    })
  );
  const text = await res.text();
  if (text.trim().startsWith("{")) return JSON.parse(text);
  const line = text
    .split(/\r?\n/)
    .filter((l) => l.startsWith("data:"))
    .pop();
  return JSON.parse((line ?? "{}").slice(5).trim());
}

describe("Phase 0 Sprint 1: argToken schema hiding", () => {
  const prevNodeEnv = process.env.NODE_ENV;
  const prevAllowArg = process.env.MCP_SECURE_DB_ALLOW_ARG_TOKEN;
  let oauthSrv: LocalOAuth | undefined;
  let instance: SecureMcpServerInstance | undefined;

  afterEach(async () => {
    await instance?.closeResources();
    await instance?.engine.close();
    instance = undefined;
    await oauthSrv?.close();
    oauthSrv = undefined;
    process.env.NODE_ENV = prevNodeEnv;
    if (prevAllowArg === undefined) delete process.env.MCP_SECURE_DB_ALLOW_ARG_TOKEN;
    else process.env.MCP_SECURE_DB_ALLOW_ARG_TOKEN = prevAllowArg;
  });

  it("disables argToken when OAuth is active or NODE_ENV=production unless explicitly overridden", () => {
    delete process.env.MCP_SECURE_DB_ALLOW_ARG_TOKEN;
    process.env.NODE_ENV = "test";
    expect(isArgTokenEnabled({ oauthEnabled: false })).toBe(true);
    expect(isArgTokenEnabled({ oauthEnabled: true })).toBe(false);

    process.env.NODE_ENV = "production";
    expect(isArgTokenEnabled({ oauthEnabled: false })).toBe(false);

    process.env.MCP_SECURE_DB_ALLOW_ARG_TOKEN = "true";
    expect(isArgTokenEnabled({ oauthEnabled: true })).toBe(true);
  });

  it("omits `token` from tools/list inputSchema when OAuth is configured", async () => {
    delete process.env.MCP_SECURE_DB_ALLOW_ARG_TOKEN;
    oauthSrv = await startLocalOAuth();
    const policy = resolvePolicyObject(
      {
        version: 1,
        roles: {
          public_viewer: { tables: ["customers"] },
          analyst: { tables: ["customers"] },
          admin: { tables: ["customers"] },
        },
        templates: [
          {
            name: "cust_count",
            description: "Count customers",
            allowed_roles: ["analyst", "admin"],
            sql: "SELECT COUNT(*) AS n FROM customers LIMIT 1",
          },
        ],
      },
      process.cwd()
    );

    instance = createSecureMcpServer({
      policy,
      oauth: oauthSrv.provider(),
      audit: new AuditLogger({ enablePersistence: false }),
    });

    const tok = oauthSrv.sign({
      sub: "alice",
      email: "alice@corp.test",
      groups: ["db-analysts"],
    });
    const rpc = await listToolsRaw(instance, tok);
    const tools: any[] = rpc.result.tools;
    expect(tools.length).toBeGreaterThan(0);
    for (const tool of tools) {
      expect(tool.inputSchema?.properties?.token).toBeUndefined();
    }
  });
});
