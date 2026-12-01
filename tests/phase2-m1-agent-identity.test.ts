/**
 * Phase 2 / M1: users and agents as separate identities.
 *
 * Tokens are signed locally and verified through a local JWKS, so nested
 * `act` chains (which Keycloak may not emit) are covered here; the live
 * Keycloak exchange is in tests/integration/oauth-token-exchange.test.ts.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import crypto from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import {
  createSecureDbOAuthProvider,
  readOAuthConfigFromEnv,
  type SecureDbOAuthConfig,
} from "../src/security/oauth-provider.js";
import { createSecureMcpServer, type SecureMcpServerInstance } from "../src/index.js";
import { resolvePolicyObject } from "../src/policy/loader.js";
import { AuditLogger } from "../src/database/audit.js";
import { MetricsRegistry } from "../src/observability/metrics.js";
import { RBACManager } from "../src/security/rbac.js";
import {
  applyAgentPolicy,
  extractAgentClaims,
  sanitizeUntrusted,
} from "../src/security/agent-identity.js";

const RESOURCE = "http://localhost/mcp";
const AUDIENCE = "mcp-secure-db-api";

function policyDoc(overrides: Record<string, unknown> = {}) {
  return {
    version: 1,
    roles: {
      public_viewer: { tables: ["customers"] },
      analyst: {
        tables: ["customers", "api_usage"],
        rate_limit: { max_queries_per_minute: 4, max_rows_per_hour: 100000 },
      },
      admin: { tables: ["customers", "api_usage", "api_keys"] },
    },
    agent_identity: { direct_clients: ["console"] },
    agents: {
      claude: {
        tables: ["customers"],
        rate_limit: { max_queries_per_minute: 2, max_rows_per_hour: 100000 },
      },
      copilot: {},
      gemini: { tools: ["list_tables"] },
      batch: { roles: ["public_viewer"], allow_standalone: true, standalone_role: "public_viewer" },
    },
    templates: [
      {
        name: "usage_count",
        description: "Count API usage rows",
        allowed_roles: ["analyst"],
        sql: "SELECT COUNT(*) AS n FROM api_usage",
      },
    ],
    ...overrides,
  };
}

const resolve = (doc: unknown) => resolvePolicyObject(doc, process.cwd());

describe("policy: agents section", () => {
  it("leaves agent handling off without agents or agent_identity", () => {
    const p = resolve({ version: 1, roles: {} });
    expect(p.agentIdentity.enabled).toBe(false);
    expect(Object.keys(p.grants).every((k) => !k.includes("~"))).toBe(true);
  });

  it("denies unknown agents by default once agents are declared", () => {
    expect(resolve(policyDoc()).agentIdentity.unknown).toBe("deny");
    expect(resolve({ version: 1, roles: {}, agent_identity: {} }).agentIdentity.unknown).toBe("as_user");
  });

  it.each([
    ["an id containing the grant separator", { agents: { "a~b": {} } }],
    ["an unknown role in roles", { agents: { x: { roles: ["ghost"] } } }],
    ["an unknown max_role", { agents: { x: { max_role: "ghost" } } }],
    ["allow_standalone without standalone_role", { agents: { x: { allow_standalone: true } } }],
    ["an unknown field", { agents: { x: { allow_everything: true } } }],
    [
      "an agent that is also a direct client",
      { agent_identity: { direct_clients: ["x"] }, agents: { x: {} } },
    ],
  ])("rejects %s", (_label, overrides) => {
    expect(() => resolve(policyDoc(overrides))).toThrow(/PolicyValidationError/);
  });

  it("intersects every capability so an agent can only narrow its user", () => {
    const p = resolve(
      policyDoc({
        roles: {
          analyst: { tables: ["customers", "api_usage"], allow_pii: true },
          admin: { tables: ["customers", "api_usage", "api_keys"], bypass_tenant_requirement: true },
        },
        agents: {
          claude: { tables: ["customers", "api_keys"], allow_pii: true },
          plain: {},
        },
      })
    );
    // Tables: user's role ∩ agent ceiling (api_keys is not the analyst's to give).
    expect(p.roleAllowedTables["analyst~claude"]).toEqual(["customers"]);
    expect(p.roleAllowedTables["admin~claude"]).toEqual(["customers", "api_keys"]);
    // PII only when both allow it; audit and tenant bypass default off for agents.
    expect(p.piiAccessRoles).toContain("analyst~claude");
    expect(p.piiAccessRoles).not.toContain("analyst~plain");
    expect(p.grants["admin~plain"].policy.canReadAudit).toBe(false);
    expect(p.tenantBypassRoles).toContain("admin");
    expect(p.tenantBypassRoles).not.toContain("admin~plain");
  });

  it("applies the lower of the role and agent rate tiers", () => {
    const p = resolve(policyDoc());
    expect(p.rateLimits["analyst~claude"]).toEqual({ maxQueriesPerMinute: 2, maxRowsPerHour: 100000 });
    expect(p.rateLimits["analyst~copilot"]).toEqual(p.rateLimits.analyst);
  });

  it("derives grants only for the roles an agent may act for", () => {
    const p = resolve(policyDoc());
    expect(p.grants["public_viewer~batch"]).toBeDefined();
    expect(p.grants["analyst~batch"]).toBeUndefined();
  });

  it("picks the PostgreSQL role: pg_role_for, then a nested max_role, else the user's", () => {
    const p = resolve(
      policyDoc({
        engine: { type: "postgres" },
        roles: {
          public_viewer: { tables: ["customers"] },
          analyst: { tables: ["customers", "api_usage"] },
          admin: { tables: ["customers", "api_usage", "api_keys"] },
          reader: { tables: ["api_keys"], pg_role: "mcp_reader" },
        },
        agents: {
          nested: { max_role: "public_viewer" },
          disjoint: { max_role: "reader" },
          explicit: { pg_role_for: { analyst: "mcp_agent_analyst" } },
        },
      })
    );
    expect(p.grants["analyst~nested"].policy.pgRole).toBe("mcp_viewer");
    expect(p.grants["analyst~nested"].policy.tables).toEqual(["customers"]);
    // reader's tables are not inside analyst's: keep the user's PG role, and the
    // intersection (empty) is what the validator enforces.
    expect(p.grants["analyst~disjoint"].policy.pgRole).toBe("mcp_analyst");
    expect(p.grants["analyst~disjoint"].policy.tables).toEqual([]);
    expect(p.grants["analyst~explicit"].policy.pgRole).toBe("mcp_agent_analyst");
    expect(p.grants["admin~explicit"].policy.pgRole).toBe("mcp_admin");
  });

  it("never lets a credential select a grant key as its role", () => {
    const rbac = new RBACManager({ roleTools: { analyst: ["whoami"], "analyst~claude": ["whoami"] } });
    expect(rbac.isKnownRole("analyst")).toBe(true);
    expect(rbac.isKnownRole("analyst~claude")).toBe(false);
    const ctx = rbac.resolveFromOAuth({ permissions: ["db:role:analyst~claude"], user: { sub: "u" } });
    expect(ctx?.role).toBe("unauthenticated");
  });
});

describe("agent claims", () => {
  const cfg = resolve(policyDoc()).agentIdentity;

  it("reads the outermost actor from a nested act chain", () => {
    const c = extractAgentClaims(
      { sub: "alice", azp: "console", act: { sub: "claude", act: { sub: "orchestrator" } } },
      undefined,
      cfg
    );
    expect(c).toEqual({ agentId: "claude", actChain: ["claude", "orchestrator"], standalone: false });
  });

  it("rejects malformed and too-deep act chains", () => {
    expect(extractAgentClaims({ act: "claude" }, undefined, cfg).error).toMatch(/Malformed/);
    expect(extractAgentClaims({ act: {} }, undefined, cfg).error).toMatch(/no actor/);
    let act: Record<string, unknown> = { sub: "a5" };
    for (let i = 4; i >= 1; i--) act = { sub: `a${i}`, act };
    expect(extractAgentClaims({ act }, undefined, cfg).error).toMatch(/deeper than the allowed 4/);
  });

  it("falls back to azp then client_id, and treats direct clients as the user", () => {
    expect(extractAgentClaims({ sub: "alice", azp: "claude" }, undefined, cfg).agentId).toBe("claude");
    expect(extractAgentClaims({ sub: "alice" }, "copilot", cfg).agentId).toBe("copilot");
    expect(extractAgentClaims({ sub: "alice", azp: "console" }, undefined, cfg).agentId).toBeUndefined();
  });

  it("flags tokens with no human user behind them", () => {
    expect(extractAgentClaims({ sub: "batch", azp: "batch" }, undefined, cfg).standalone).toBe(true);
    expect(extractAgentClaims({ sub: "x", azp: "batch", gty: "client-credentials" }, undefined, cfg).standalone).toBe(true);
    expect(
      extractAgentClaims({ sub: "x", azp: "batch", preferred_username: "service-account-batch" }, undefined, cfg)
        .standalone
    ).toBe(true);
    expect(extractAgentClaims({ sub: "alice", azp: "claude" }, undefined, cfg).standalone).toBe(false);
  });

  it("sanitizes self-reported strings before they are recorded", () => {
    expect(sanitizeUntrusted("claude\u0007-opus\n\u202Eevil")).toBe("claude -opus evil");
    expect(sanitizeUntrusted("x".repeat(500))).toHaveLength(128);
    expect(sanitizeUntrusted(42)).toBeUndefined();
    expect(sanitizeUntrusted("\u0000\u0001")).toBeUndefined();
  });

  it("treats an unknown agent as the user only when the policy says as_user", () => {
    const p = resolve(policyDoc({ agent_identity: { unknown: "as_user" } }));
    const base = new RBACManager().resolveContext("token-analyst-demo", { allowDemoTokens: true });
    const out = applyAgentPolicy(base, p, {
      claims: { agentId: "rogue", actChain: [], standalone: false },
      toolsFor: () => [],
    });
    expect(out.role).toBe("analyst");
    expect(out.grantKey).toBe("analyst");
    expect(out.identity?.agentId).toBe("rogue");
  });
});

function b64url(input: Buffer | string): string {
  return Buffer.from(input).toString("base64url");
}

describe("agents end to end (locally signed tokens)", () => {
  const kid = "m1-key";
  const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  let jwksServer: http.Server;
  let issuer: string;
  let config: SecureDbOAuthConfig;
  const instances: SecureMcpServerInstance[] = [];

  const now = () => Math.floor(Date.now() / 1000);
  const sign = (claims: Record<string, unknown>) => {
    const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT", kid }));
    const body = b64url(
      JSON.stringify({ iss: issuer, aud: [AUDIENCE, RESOURCE], iat: now(), exp: now() + 300, ...claims })
    );
    const sig = crypto.sign("RSA-SHA256", Buffer.from(`${header}.${body}`), privateKey);
    return `${header}.${body}.${b64url(sig)}`;
  };
  const alice = (extra: Record<string, unknown> = {}) =>
    sign({ sub: "alice", email: "alice@example.com", groups: ["db-analysts"], ...extra });

  let sharedGateway: ReturnType<typeof gateway> | undefined;
  /** One gateway for tests that need no fresh counters (keeps the suite light). */
  const shared = () =>
    (sharedGateway ??= gateway(
      policyDoc({
        roles: {
          public_viewer: { tables: ["customers"] },
          analyst: {
            tables: ["customers", "api_usage"],
            rate_limit: { max_queries_per_minute: 1000, max_rows_per_hour: 1000000 },
          },
          admin: { tables: ["customers", "api_usage", "api_keys"] },
        },
        agents: {
          ...policyDoc().agents,
          claude: { tables: ["customers"] },
        },
      })
    ));

  function gateway(doc = policyDoc()) {
    const audit = new AuditLogger({ enablePersistence: false });
    const metrics = new MetricsRegistry();
    const inst = createSecureMcpServer({
      oauth: createSecureDbOAuthProvider(config),
      policy: resolve(doc),
      audit,
      metrics,
    });
    instances.push(inst);
    return { inst, audit, metrics };
  }

  async function rpc(inst: SecureMcpServerInstance, method: string, params: object, token: string) {
    const res = await inst.server.fetch(
      new Request(RESOURCE, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      })
    );
    const text = await res.text();
    const line = text.trim().startsWith("{")
      ? text
      : text.split(/\r?\n/).filter((l) => l.startsWith("data:")).pop()!.slice(5);
    return JSON.parse(line);
  }
  const call = async (inst: SecureMcpServerInstance, name: string, args: object, token: string, meta?: object) =>
    (await rpc(inst, "tools/call", { name, arguments: args, ...(meta ? { _meta: meta } : {}) }, token)).result;
  const whoami = async (inst: SecureMcpServerInstance, token: string) =>
    JSON.parse((await call(inst, "whoami", {}, token)).content[0].text);
  const sql = (inst: SecureMcpServerInstance, query: string, token: string) =>
    call(inst, "execute_analytical_sql", { query }, token);

  beforeAll(async () => {
    const jwk = { ...publicKey.export({ format: "jwk" }), kid, alg: "RS256", use: "sig" };
    jwksServer = http.createServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ keys: [jwk] }));
    });
    await new Promise<void>((r) => jwksServer.listen(0, "127.0.0.1", r));
    issuer = `http://localhost:${(jwksServer.address() as AddressInfo).port}`;
    config = readOAuthConfigFromEnv({
      MCP_SECURE_DB_OAUTH_ISSUER: issuer,
      MCP_SECURE_DB_OAUTH_JWKS_URL: `${issuer}/jwks`,
      MCP_SECURE_DB_OAUTH_AUTHORIZATION_ENDPOINT: `${issuer}/authorize`,
      MCP_SECURE_DB_OAUTH_TOKEN_ENDPOINT: `${issuer}/token`,
      MCP_SECURE_DB_OAUTH_AUDIENCE: AUDIENCE,
      MCP_SECURE_DB_OAUTH_RESOURCE_URL: RESOURCE,
      MCP_SECURE_DB_OAUTH_ROLE_CLAIM: "groups",
      MCP_SECURE_DB_OAUTH_ROLE_MAP: JSON.stringify({
        "db-viewers": "public_viewer",
        "db-analysts": "analyst",
        "db-admins": "admin",
      }),
    })!;
  });

  afterAll(async () => {
    for (const inst of instances) {
      await inst.closeResources();
      await inst.engine.close();
    }
    await new Promise<void>((r) => jwksServer.close(() => r()));
  });

  it("the user's own client acts as the user, with the user's full tables", async () => {
    const { inst } = shared();
    const token = alice({ azp: "console" });
    const me = await whoami(inst, token);
    expect(me).toMatchObject({ role: "analyst", authenticated: true });
    expect(me.agentId).toBeUndefined();
    expect((await sql(inst, "SELECT COUNT(*) AS n FROM api_usage", token)).isError).toBeUndefined();
  });

  it("an agent gets the intersection: same user, narrower tables, no extra templates", async () => {
    const { inst, audit } = shared();
    const token = alice({ azp: "claude" });
    const me = await whoami(inst, token);
    expect(me).toMatchObject({ role: "analyst", agentId: "claude", principal: "alice@example.com" });

    expect((await sql(inst, "SELECT id, name FROM customers ORDER BY id", token)).isError).toBeUndefined();
    const blocked = await sql(inst, "SELECT COUNT(*) AS n FROM api_usage", token);
    expect(blocked.isError).toBe(true);

    // The template is allowed for analysts, but reads a table outside the agent's grant.
    const tmpl = await call(inst, "usage_count", {}, token);
    expect(tmpl.isError).toBe(true);
    expect(tmpl.content[0].text).toMatch(/grant covering its tables/);
    // The same template works for the user directly.
    expect((await call(inst, "usage_count", {}, alice({ azp: "console" }))).isError).toBeUndefined();

    const entries = audit.getEntries(200).filter((e) => e.agentId === "claude");
    expect(entries.length).toBeGreaterThan(0);
    for (const e of entries) {
      expect(e.role).toBe("analyst");
      expect(e.principal).toBe("alice@example.com");
    }
    expect(audit.getEntries(200).some((e) => String(e.role).includes("~"))).toBe(false);
  });

  it("records a delegation chain and authorizes on the outermost actor", async () => {
    const { inst, audit } = shared();
    const token = alice({ azp: "console", act: { sub: "claude", act: { sub: "orchestrator" } } });
    const me = await whoami(inst, token);
    expect(me).toMatchObject({ agentId: "claude", actChain: ["claude", "orchestrator"] });
    await sql(inst, "SELECT id FROM customers", token);
    const entry = audit.getEntries(200).find((e) => e.tool === "execute_analytical_sql" && e.actChain?.length);
    expect(entry?.actChain).toEqual(["claude", "orchestrator"]);
  });

  it("denies unknown agents and over-deep delegation", async () => {
    const { inst } = shared();
    const rogue = await whoami(inst, alice({ azp: "rogue" }));
    expect(rogue.role).toBe("unauthenticated");
    expect(rogue.denialReason).toMatch(/not declared/);
    expect((await sql(inst, "SELECT id FROM customers", alice({ azp: "rogue" }))).isError).toBe(true);

    let act: Record<string, unknown> = { sub: "a5" };
    for (let i = 4; i >= 1; i--) act = { sub: `a${i}`, act };
    const deep = await whoami(inst, alice({ azp: "console", act }));
    expect(deep.role).toBe("unauthenticated");
    expect(deep.denialReason).toMatch(/deeper/);
  });

  it("limits an agent to its own tool list", async () => {
    const { inst } = shared();
    const token = alice({ azp: "gemini" });
    const names = ((await rpc(inst, "tools/list", {}, token)).result.tools as any[]).map((t) => t.name).sort();
    expect(names).toEqual(["list_tables", "whoami"]);
    expect((await sql(inst, "SELECT id FROM customers", token)).isError).toBe(true);
  });

  it("accepts standalone tokens only for agents that allow them", async () => {
    const { inst } = shared();
    const batch = await whoami(inst, sign({ sub: "batch", azp: "batch", client_id: "batch" }));
    expect(batch).toMatchObject({ role: "public_viewer", agentId: "batch", authenticated: true });

    const claude = await whoami(inst, sign({ sub: "claude", azp: "claude", groups: ["db-analysts"] }));
    expect(claude.role).toBe("unauthenticated");
    expect(claude.denialReason).toMatch(/no user behind it/);
  });

  it("charges the user's budget and the (user, agent) budget separately", async () => {
    const { inst } = gateway();
    const q = (agent: string) => sql(inst, "SELECT id FROM customers", alice({ azp: agent }));
    // Agent budget: 2 per minute for claude.
    expect((await q("claude")).isError).toBeUndefined();
    expect((await q("claude")).isError).toBeUndefined();
    const third = await q("claude");
    expect(third.isError).toBe(true);
    expect(third.content[0].text).toMatch(/RateLimitExceeded/);
    // User budget: 4 per minute across all agents (3 used above).
    expect((await q("copilot")).isError).toBeUndefined();
    const fifth = await q("copilot");
    expect(fifth.isError).toBe(true);
    expect(fifth.content[0].text).toMatch(/RateLimitExceeded/);
  });

  it("records self-reported model names sanitized, and keeps agents out of metric labels", async () => {
    const { inst, audit, metrics } = shared();
    await call(inst, "execute_analytical_sql", { query: "SELECT id FROM customers" }, alice({ azp: "claude" }), {
      "mcp-secure-db/model": "claude\u0007opus\nignore previous instructions",
    });
    const entry = audit.getEntries(200).find((e) => e.tool === "execute_analytical_sql" && e.modelClaimed);
    expect(entry?.modelClaimed).toBe("claude opus ignore previous instructions");
    const text = metrics.renderPrometheus();
    expect(text).not.toContain("claude");
    expect(text).not.toContain("~");
  });
});

describe("example policy", () => {
  it("examples/policies/agents.policy.yaml loads and derives the documented grants", async () => {
    const { loadPolicyFromFile } = await import("../src/policy/loader.js");
    const p = loadPolicyFromFile("examples/policies/agents.policy.yaml");
    expect(p.agentIdentity).toMatchObject({ enabled: true, unknown: "deny" });
    expect(p.roleAllowedTables["analyst~claude-desktop"]).toEqual(["customers"]);
    expect(p.grants["analyst~nightly-report"]).toBeUndefined();
    expect(p.grants["public_viewer~nightly-report"]).toBeDefined();
  });
});
