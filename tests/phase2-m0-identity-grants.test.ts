/**
 * Phase 2 / M0: one identity per call and precomputed grant keys.
 * No behaviour change: every grant key equals its role until agents exist.
 */
import { describe, it, expect } from "vitest";
import {
  attachIdentity,
  baseRoleOf,
  createRequestIdentityResolver,
  grantKeyFor,
  grantOf,
} from "../src/security/identity.js";
import {
  assertGrantsRegistered,
  buildDefaultDemoPolicy,
  deriveGrants,
  resolvePolicyObject,
} from "../src/policy/loader.js";
import { RBACManager, ROLE_TOOLS } from "../src/security/rbac.js";
import { AuditLogger } from "../src/database/audit.js";
import { MetricsRegistry } from "../src/observability/metrics.js";
import { createSecureMcpServer } from "../src/index.js";
import type { SecurityContext } from "../src/types.js";

const DEMO_TOKENS: Record<string, string> = {
  public_viewer: "token-viewer-demo",
  analyst: "token-analyst-demo",
  admin: "token-admin-demo",
};

describe("grant keys", () => {
  it("equals the role without an agent and combines role~agent with one", () => {
    expect(grantKeyFor("analyst")).toBe("analyst");
    expect(grantKeyFor("analyst", "claude_agent")).toBe("analyst~claude_agent");
    expect(baseRoleOf("analyst~claude_agent")).toBe("analyst");
    expect(baseRoleOf("admin")).toBe("admin");
  });

  it("maps every role to itself for the demo policy and a custom-role policy", () => {
    const demo = buildDefaultDemoPolicy();
    expect(Object.keys(demo.grants).sort()).toEqual(Object.keys(demo.roles).sort());
    for (const [key, grant] of Object.entries(demo.grants)) {
      expect(grant).toMatchObject({ baseRole: key });
      expect(grant.policy).toBe(demo.roles[key]);
    }
    expect(() => assertGrantsRegistered(demo)).not.toThrow();

    const custom = resolvePolicyObject(
      {
        version: 1,
        roles: {
          analyst: { tables: [] },
          finance_analyst: { tables: [], allow_pii: true },
        },
      },
      process.cwd()
    );
    expect(Object.keys(custom.grants).sort()).toEqual(
      ["admin", "analyst", "finance_analyst", "public_viewer"]
    );
    expect(() => assertGrantsRegistered(custom)).not.toThrow();
  });

  it("refuses to start when a grant key is missing from an enforcement map", () => {
    const policy = buildDefaultDemoPolicy();
    const broken = {
      ...policy,
      grants: {
        ...policy.grants,
        "analyst~ghost": { baseRole: "analyst", agentId: "ghost", policy: policy.roles.analyst },
      },
    };
    expect(() => assertGrantsRegistered(broken)).toThrow(/analyst~ghost.*roleAllowedTables/);
  });

  it("derives no grant for unauthenticated", () => {
    expect(deriveGrants(buildDefaultDemoPolicy().roles)).not.toHaveProperty("unauthenticated");
  });
});

describe("request identity resolver", () => {
  const rbac = new RBACManager();
  const pure = (token?: string | null) => rbac.resolveContext(token, { allowDemoTokens: true });

  it("attaches an identity whose base role and grant key match the role", () => {
    const ctx = attachIdentity(pure(DEMO_TOKENS.analyst));
    expect(ctx.grantKey).toBe("analyst");
    expect(ctx.identity).toEqual({
      userPrincipal: "analyst@demo.internal",
      baseRole: "analyst",
      authSource: "token",
      actChain: [],
    });
  });

  it("resolves once per auth object and token, and never shares across requests", () => {
    const resolve = createRequestIdentityResolver((token) => pure(token));
    const authA = {};
    const authB = {};
    const first = resolve(DEMO_TOKENS.analyst, { auth: authA });
    const again = resolve(DEMO_TOKENS.analyst, { auth: authA });
    expect(again).toBe(first);
    expect(resolve.resolutions).toBe(1);

    resolve(DEMO_TOKENS.admin, { auth: authA });
    resolve(DEMO_TOKENS.analyst, { auth: authB });
    expect(resolve.resolutions).toBe(3);
  });

  it("falls back to the request object and does not cache anchorless calls", () => {
    const resolve = createRequestIdentityResolver((token) => pure(token));
    const req = {};
    resolve(undefined, { request: req });
    resolve(undefined, { request: req });
    expect(resolve.resolutions).toBe(1);
    resolve(DEMO_TOKENS.admin);
    resolve(DEMO_TOKENS.admin);
    expect(resolve.resolutions).toBe(3);
  });

  it("gives the same answer cached or fresh (pure) for every credential", () => {
    const tokens = [undefined, "", "Bearer ", "nope", ...Object.values(DEMO_TOKENS)];
    for (const token of tokens) {
      const cached = createRequestIdentityResolver((t) => pure(t));
      const anchor = { auth: {} };
      const viaCache = (cached(token, anchor), cached(token, anchor));
      const fresh = createRequestIdentityResolver((t) => pure(t))(token);
      expect(viaCache).toEqual(fresh);
    }
  });

  it("returns frozen contexts so one handler cannot change another's view", () => {
    const resolve = createRequestIdentityResolver((token) => pure(token));
    const ctx = resolve(DEMO_TOKENS.admin, { auth: {} });
    expect(Object.isFrozen(ctx)).toBe(true);
    expect(Object.isFrozen(ctx.identity)).toBe(true);
    expect(Object.isFrozen(ctx.allowedTools)).toBe(true);
    expect(() => {
      (ctx as SecurityContext).role = "public_viewer";
    }).toThrow();
  });
});

describe("unchanged outcomes", () => {
  it("tool access by grant key matches access by role for every role and tool", () => {
    const rbac = new RBACManager();
    const tools = [...new Set(Object.values(ROLE_TOOLS).flat())];
    for (const token of [undefined, ...Object.values(DEMO_TOKENS)]) {
      const ctx = attachIdentity(rbac.resolveContext(token, { allowDemoTokens: true }));
      expect(grantOf(ctx)).toBe(ctx.role);
      for (const tool of tools) {
        expect(rbac.canAccessTool(grantOf(ctx), tool)).toBe(rbac.canAccessTool(ctx.role, tool));
      }
    }
  });

  it("server contexts carry identity and grant key for every demo role", async () => {
    const instance = createSecureMcpServer({ audit: new AuditLogger({ enablePersistence: false }) });
    try {
      for (const [role, token] of Object.entries(DEMO_TOKENS)) {
        const ctx = instance.resolveAuthContext(token);
        expect(ctx.role).toBe(role);
        expect(ctx.grantKey).toBe(role);
        expect(ctx.identity?.baseRole).toBe(role);
      }
      const anon = instance.resolveAuthContext(undefined);
      expect(anon.grantKey).toBe("unauthenticated");
    } finally {
      await instance.closeResources();
    }
  });
});

describe("records never carry a combined grant key", () => {
  it("audit stores the base role", () => {
    const audit = new AuditLogger({ enablePersistence: false });
    const entry = audit.log({
      principal: "p@example.com",
      role: "analyst~claude_agent",
      query: "SELECT 1",
      status: "SUCCESS",
    });
    expect(entry.role).toBe("analyst");
  });

  it("metrics label the base role", () => {
    const metrics = new MetricsRegistry();
    metrics.incRequest("tools/call", "list_tables", "analyst~claude_agent", "SUCCESS");
    metrics.incBlock("rbac", "analyst~claude_agent", "BLOCKED_RBAC");
    metrics.addRowsReturned("analyst~claude_agent", "list_tables", 3);
    const text = metrics.renderPrometheus();
    expect(text).not.toContain("~");
    expect(text).toContain('role="analyst"');
  });
});

describe("one resolution per call over HTTP", () => {
  it("middleware and tool handler share one resolved identity", async () => {
    const instance = createSecureMcpServer({ audit: new AuditLogger({ enablePersistence: false }) });
    try {
      const resolver = instance.resolveAuthContext as unknown as { resolutions: number };
      const before = resolver.resolutions;
      const res = await instance.server.fetch(
        new Request("http://localhost/mcp", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            accept: "application/json, text/event-stream",
            authorization: `Bearer ${DEMO_TOKENS.analyst}`,
          },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: { name: "list_tables", arguments: {} },
          }),
        })
      );
      const body = await res.text();
      expect(body).toContain("customers");
      expect(resolver.resolutions - before).toBe(1);
    } finally {
      await instance.closeResources();
    }
  });
});
