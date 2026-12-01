/**
 * Live OAuth check against a real Keycloak (docker/keycloak/realm-mcp.json).
 * Tokens come from Keycloak's client-credentials flow and are verified by the
 * gateway through Keycloak's JWKS. Needs KEYCLOAK_URL (e.g. http://localhost:58080).
 */
import { describe, it, expect, afterAll } from "vitest";
import { createSecureMcpServer, type SecureMcpServerInstance } from "../../src/index.js";
import { resolvePolicyObject } from "../../src/policy/loader.js";

const kc = process.env.KEYCLOAK_URL?.replace(/\/+$/, "");
if (!kc && process.env.CI) {
  throw new Error("KEYCLOAK_URL must be set in CI");
}
const REALM = kc ? `${kc}/realms/mcp` : "";

async function token(clientId: string, secret: string): Promise<string> {
  const res = await fetch(`${REALM}/protocol/openid-connect/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "client_credentials", client_id: clientId, client_secret: secret }),
  });
  const body = (await res.json()) as { access_token?: string };
  if (!body.access_token) throw new Error(`Keycloak returned no token for ${clientId}`);
  return body.access_token;
}

async function rpc(instance: SecureMcpServerInstance, method: string, params: object, bearer?: string) {
  const res = await instance.server.fetch(
    new Request("http://localhost/mcp", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        ...(bearer ? { authorization: `Bearer ${bearer}` } : {}),
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    })
  );
  const text = await res.text();
  if (res.status !== 200) return { status: res.status, json: null as any };
  const line = text.trim().startsWith("{")
    ? text
    : text.split(/\r?\n/).filter((l: string) => l.startsWith("data:")).pop()!.slice(5);
  return { status: res.status, json: JSON.parse(line) };
}

function gateway(issuer: string): SecureMcpServerInstance {
  const env = {
    MCP_SECURE_DB_OAUTH_ISSUER: issuer,
    MCP_SECURE_DB_OAUTH_JWKS_URL: `${REALM}/protocol/openid-connect/certs`,
    MCP_SECURE_DB_OAUTH_AUTHORIZATION_ENDPOINT: `${REALM}/protocol/openid-connect/auth`,
    MCP_SECURE_DB_OAUTH_TOKEN_ENDPOINT: `${REALM}/protocol/openid-connect/token`,
    MCP_SECURE_DB_OAUTH_AUDIENCE: "mcp-secure-db-api",
    MCP_SECURE_DB_OAUTH_RESOURCE_URL: "http://localhost/mcp",
    MCP_SECURE_DB_OAUTH_ROLE_CLAIM: "roles",
    MCP_SECURE_DB_OAUTH_TENANT_CLAIM: "tenant_id",
    MCP_SECURE_DB_OAUTH_ROLE_MAP: JSON.stringify({
      "db-viewers": "public_viewer",
      "db-analysts": "analyst",
      "db-admins": "admin",
      "db-finance": "finance_analyst",
    }),
  };
  const saved: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(env)) {
    saved[k] = process.env[k];
    process.env[k] = v;
  }
  try {
    return createSecureMcpServer({
      policy: resolvePolicyObject(
        {
          version: 1,
          adhoc_sql: { allowed_roles: ["analyst", "admin", "finance_analyst"] },
          roles: {
            public_viewer: { tables: ["customers"] },
            analyst: { tables: ["customers", "api_usage"] },
            admin: { tables: ["customers", "api_usage", "api_keys"] },
            finance_analyst: { tables: ["customers"], allow_pii: true, rank: 25 },
          },
        },
        process.cwd()
      ),
    });
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

const tools = async (instance: SecureMcpServerInstance, bearer?: string) => {
  const r = await rpc(instance, "tools/list", {}, bearer);
  return { status: r.status, names: (r.json?.result?.tools ?? []).map((t: any) => t.name) as string[] };
};

describe.skipIf(!kc)("OAuth with a live Keycloak", () => {
  const instances: SecureMcpServerInstance[] = [];
  const make = (issuer = REALM) => {
    const inst = gateway(issuer);
    instances.push(inst);
    return inst;
  };
  afterAll(async () => {
    for (const inst of instances) await inst.engine.close();
  });

  it("maps real Keycloak tokens to built-in roles", async () => {
    const gw = make();
    const viewer = await tools(gw, await token("mcp-viewer", "test-viewer-secret"));
    expect(viewer.status).toBe(200);
    expect(viewer.names).toContain("list_tables");
    expect(viewer.names).not.toContain("execute_analytical_sql");

    const admin = await tools(gw, await token("mcp-admin", "test-admin-secret"));
    // Mapped to both admin and analyst groups: the higher-ranked admin wins
    expect(admin.names).toContain("get_security_audit_log");
  });

  it("carries the analyst's tenant from the token and runs queries", async () => {
    const gw = make();
    const bearer = await token("mcp-analyst", "test-analyst-secret");
    const who = await rpc(gw, "tools/call", { name: "whoami", arguments: {} }, bearer);
    const me = JSON.parse(who.json.result.content[0].text);
    expect(me.role).toBe("analyst");
    expect(me.tenantId ?? me.tenant_id).toBe("tenant_acme");
    expect(me.authSource).toBe("oauth");

    const q = await rpc(
      gw,
      "tools/call",
      { name: "execute_analytical_sql", arguments: { query: "SELECT id, name FROM customers ORDER BY id" } },
      bearer
    );
    expect(q.json.result.isError).toBeUndefined();
    expect(JSON.parse(q.json.result.content[0].text).rowCount).toBeGreaterThan(0);
  });

  it("maps a Keycloak group to a custom policy role", async () => {
    const gw = make();
    const bearer = await token("mcp-finance", "test-finance-secret");
    const who = await rpc(gw, "tools/call", { name: "whoami", arguments: {} }, bearer);
    expect(JSON.parse(who.json.result.content[0].text).role).toBe("finance_analyst");
    const q = await rpc(
      gw,
      "tools/call",
      { name: "execute_analytical_sql", arguments: { query: "SELECT name, billing_email FROM customers ORDER BY id" } },
      bearer
    );
    expect(q.json.result.isError).toBeUndefined();
  });

  it("rejects a token without the gateway's audience", async () => {
    const gw = make();
    const res = await tools(gw, await token("mcp-no-audience", "test-no-audience-secret"));
    expect(res.status).toBe(401);
  });

  it("rejects a token from a different issuer", async () => {
    const gw = make(`${kc}/realms/some-other-realm`);
    const res = await tools(gw, await token("mcp-analyst", "test-analyst-secret"));
    expect(res.status).toBe(401);
  });

  it("rejects an expired token", async () => {
    const gw = make();
    const bearer = await token("mcp-short-lived", "test-short-lived-secret");
    expect((await tools(gw, bearer)).status).toBe(200);
    await new Promise((r) => setTimeout(r, 3500));
    expect((await tools(gw, bearer)).status).toBe(401);
  }, 15000);

  it("rejects no token, a static API key, and a tampered token", async () => {
    const gw = make();
    expect((await tools(gw)).status).toBe(401);
    expect((await tools(gw, "token-admin-demo")).status).toBe(401);
    const good = await token("mcp-viewer", "test-viewer-secret");
    const [h, p, s] = good.split(".");
    const claims = JSON.parse(Buffer.from(p, "base64url").toString());
    claims.roles = ["db-admins"];
    const forged = `${h}.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.${s}`;
    expect((await tools(gw, forged)).status).toBe(401);
  });
});
