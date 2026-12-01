/**
 * Live agent identity (Phase 2 M1) against a real Keycloak 26.4
 * (docker/keycloak/realm-mcp.json): a user signs in through the console client,
 * an agent client exchanges that token (RFC 8693, Keycloak standard token
 * exchange), and the gateway reads the agent from `azp`. Needs KEYCLOAK_URL.
 */
import { describe, it, expect, afterAll } from "vitest";
import { createSecureMcpServer, type SecureMcpServerInstance } from "../../src/index.js";
import { resolvePolicyObject } from "../../src/policy/loader.js";
import { AuditLogger } from "../../src/database/audit.js";

const kc = process.env.KEYCLOAK_URL?.replace(/\/+$/, "");
if (!kc && process.env.CI) {
  throw new Error("KEYCLOAK_URL must be set in CI");
}
const REALM = kc ? `${kc}/realms/mcp` : "";
const TOKEN_URL = `${REALM}/protocol/openid-connect/token`;

async function postToken(params: Record<string, string>): Promise<string> {
  const res = await fetch(TOKEN_URL, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(params),
  });
  const body = (await res.json()) as { access_token?: string; error?: string; error_description?: string };
  if (!body.access_token) {
    throw new Error(`Keycloak token request failed: ${body.error} ${body.error_description ?? ""}`);
  }
  return body.access_token;
}

const userToken = () =>
  postToken({
    grant_type: "password",
    client_id: "mcp-console",
    client_secret: "test-console-secret",
    username: "alice",
    password: "alice-test-password",
    scope: "openid",
  });

const exchange = (subjectToken: string, clientId: string, secret: string) =>
  postToken({
    grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
    client_id: clientId,
    client_secret: secret,
    subject_token: subjectToken,
    subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
    requested_token_type: "urn:ietf:params:oauth:token-type:access_token",
  });

function claimsOf(jwt: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(jwt.split(".")[1], "base64url").toString());
}

async function rpc(instance: SecureMcpServerInstance, method: string, params: object, bearer: string) {
  const res = await instance.server.fetch(
    new Request("http://localhost/mcp", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        authorization: `Bearer ${bearer}`,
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

const call = async (gw: SecureMcpServerInstance, name: string, args: object, bearer: string) =>
  (await rpc(gw, "tools/call", { name, arguments: args }, bearer)).json.result;

function gateway(audit: AuditLogger): SecureMcpServerInstance {
  const env = {
    MCP_SECURE_DB_OAUTH_ISSUER: REALM,
    MCP_SECURE_DB_OAUTH_JWKS_URL: `${REALM}/protocol/openid-connect/certs`,
    MCP_SECURE_DB_OAUTH_AUTHORIZATION_ENDPOINT: `${REALM}/protocol/openid-connect/auth`,
    MCP_SECURE_DB_OAUTH_TOKEN_ENDPOINT: TOKEN_URL,
    MCP_SECURE_DB_OAUTH_AUDIENCE: "mcp-secure-db-api",
    MCP_SECURE_DB_OAUTH_RESOURCE_URL: "http://localhost/mcp",
    MCP_SECURE_DB_OAUTH_ROLE_CLAIM: "roles",
    MCP_SECURE_DB_OAUTH_ROLE_MAP: JSON.stringify({
      "db-viewers": "public_viewer",
      "db-analysts": "analyst",
      "db-admins": "admin",
    }),
  };
  const saved: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(env)) {
    saved[k] = process.env[k];
    process.env[k] = v;
  }
  try {
    return createSecureMcpServer({
      audit,
      policy: resolvePolicyObject(
        {
          version: 1,
          roles: {
            public_viewer: { tables: ["customers"] },
            analyst: { tables: ["customers", "api_usage"] },
            admin: { tables: ["customers", "api_usage", "api_keys"] },
          },
          agent_identity: { direct_clients: ["mcp-console"] },
          agents: {
            "mcp-agent": { tables: ["customers"] },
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

describe.skipIf(!kc)("Agent identity with a live Keycloak token exchange", () => {
  const audit = new AuditLogger({ enablePersistence: false });
  const gw = kc ? gateway(audit) : (undefined as unknown as SecureMcpServerInstance);
  afterAll(async () => {
    await gw?.engine.close();
  });

  it("treats the user's own console token as the user, with no agent", async () => {
    const bearer = await userToken();
    const me = JSON.parse((await call(gw, "whoami", {}, bearer)).content[0].text);
    expect(me.role).toBe("analyst");
    expect(me.agentId).toBeUndefined();
    const q = await call(gw, "execute_analytical_sql", { query: "SELECT COUNT(*) AS n FROM api_usage" }, bearer);
    expect(q.isError).toBeUndefined();
  });

  it("records user and agent separately after an exchange and narrows tables", async () => {
    const agentBearer = await exchange(await userToken(), "mcp-agent", "test-agent-secret");
    const claims = claimsOf(agentBearer);
    expect(claims.azp).toBe("mcp-agent");

    const me = JSON.parse((await call(gw, "whoami", {}, agentBearer)).content[0].text);
    expect(me.role).toBe("analyst");
    expect(me.agentId).toBe("mcp-agent");
    // Same human as the direct console session.
    const direct = JSON.parse((await call(gw, "whoami", {}, await userToken())).content[0].text);
    expect(me.principal).toBe(direct.principal);

    const ok = await call(gw, "execute_analytical_sql", { query: "SELECT id, name FROM customers ORDER BY id" }, agentBearer);
    expect(ok.isError).toBeUndefined();

    // The user may read api_usage; the agent acting for them may not.
    const blocked = await call(gw, "execute_analytical_sql", { query: "SELECT COUNT(*) AS n FROM api_usage" }, agentBearer);
    expect(blocked.isError).toBe(true);

    const agentEntries = audit.getEntries(200).filter((e) => e.agentId === "mcp-agent");
    expect(agentEntries.length).toBeGreaterThan(0);
    for (const e of agentEntries) {
      expect(e.role).toBe("analyst");
      expect(e.principal).toBe(me.principal);
    }
  });

  it("denies an agent the policy does not declare", async () => {
    const rogueBearer = await exchange(await userToken(), "mcp-rogue-agent", "test-rogue-agent-secret");
    const me = JSON.parse((await call(gw, "whoami", {}, rogueBearer)).content[0].text);
    expect(me.role).toBe("unauthenticated");
    expect(me.denialReason).toMatch(/not declared/);
    const q = await call(gw, "execute_analytical_sql", { query: "SELECT id FROM customers" }, rogueBearer);
    expect(q.isError).toBe(true);
  });
});
