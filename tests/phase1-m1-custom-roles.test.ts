/**
 * Phase 1 / M1: custom roles declared in the policy file.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { resolvePolicyObject } from "../src/policy/loader.js";
import { createSecureMcpServer, type SecureMcpServerInstance } from "../src/index.js";
import { RBACManager } from "../src/security/rbac.js";
import { mapClaimsToIdentity } from "../src/security/oauth-provider.js";

const SCRATCH_DIR = path.resolve(process.cwd(), "tests", "scratch");
const DB_FILE = "m1-custom-roles.db";
const DB_PATH = path.join(SCRATCH_DIR, DB_FILE);

const FINANCE_KEY = "m1-finance-key";
const AUDITOR_KEY = "m1-auditor-key";
const GHOST_KEY = "m1-ghost-key";

function policyDoc(overrides: Record<string, unknown> = {}) {
  return {
    version: 1,
    engine: { type: "sqlite", sqlite_path: `./${DB_FILE}` },
    adhoc_sql: { enabled: true, allowed_roles: ["analyst", "admin", "finance_analyst"] },
    roles: {
      public_viewer: { tables: ["products"] },
      analyst: { tables: ["products"] },
      admin: { tables: ["products", "invoices"] },
      finance_analyst: {
        tables: ["invoices"],
        allow_pii: true,
        rank: 25,
        rate_limit: { max_queries_per_minute: 3, max_rows_per_hour: 1000 },
      },
      auditor: { tables: [], can_read_audit: true },
    },
    pii: { columns: { invoices: ["payer_email"] } },
    templates: [
      {
        name: "invoice_totals",
        description: "Sum invoice amounts per status",
        allowed_roles: ["finance_analyst"],
        sql: "SELECT status, SUM(amount_usd) AS total FROM invoices GROUP BY status LIMIT 10",
      },
    ],
    ...overrides,
  };
}

async function rpc(
  instance: SecureMcpServerInstance,
  method: string,
  params: Record<string, unknown>,
  token?: string
): Promise<any> {
  const res = await instance.server.fetch(
    new Request("http://localhost/mcp", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    })
  );
  const text = await res.text();
  if (text.trim().startsWith("{")) return JSON.parse(text);
  const data = text
    .split(/\r?\n/)
    .filter((l) => l.startsWith("data:"))
    .map((l) => l.slice(5).trim())
    .filter(Boolean);
  return JSON.parse(data[data.length - 1]);
}

const toolNames = async (instance: SecureMcpServerInstance, token?: string) =>
  ((await rpc(instance, "tools/list", {}, token)).result?.tools ?? []).map((t: any) => t.name).sort();

describe("Phase 1 / M1 custom roles", () => {
  beforeAll(() => {
    fs.mkdirSync(SCRATCH_DIR, { recursive: true });
    if (fs.existsSync(DB_PATH)) fs.unlinkSync(DB_PATH);
    const db = new DatabaseSync(DB_PATH);
    db.exec(`
      CREATE TABLE products (id INTEGER PRIMARY KEY, title TEXT NOT NULL);
      INSERT INTO products VALUES (1, 'Widget'), (2, 'Gadget');
      CREATE TABLE invoices (id INTEGER PRIMARY KEY, status TEXT NOT NULL, amount_usd REAL NOT NULL, payer_email TEXT NOT NULL);
      INSERT INTO invoices VALUES (1, 'paid', 100, 'a@pay.example.com'), (2, 'open', 50, 'b@pay.example.com');
    `);
    db.close();
  });

  afterAll(() => {
    try {
      fs.unlinkSync(DB_PATH);
    } catch {
      // ignore cleanup lock
    }
  });

  describe("policy validation", () => {
    it("accepts custom roles and fills defaults", () => {
      const policy = resolvePolicyObject(policyDoc(), SCRATCH_DIR);
      expect(Object.keys(policy.roles).sort()).toEqual(
        ["admin", "analyst", "auditor", "finance_analyst", "public_viewer"]
      );
      expect(policy.roles.finance_analyst).toMatchObject({
        allowPii: true,
        canReadAudit: false,
        bypassTenantRequirement: false,
        rank: 25,
        rateLimit: { maxQueriesPerMinute: 3, maxRowsPerHour: 1000 },
      });
      expect(policy.roles.auditor).toMatchObject({ allowPii: false, canReadAudit: true, rank: 15 });
      expect(policy.piiAccessRoles.sort()).toEqual(["admin", "finance_analyst"]);
      expect(policy.roleAllowedTables.finance_analyst).toEqual(["invoices"]);
    });

    it("keeps legacy three-role policies working and defaults missing built-ins", () => {
      const policy = resolvePolicyObject(
        { version: 1, roles: { analyst: { tables: ["products"] } } },
        SCRATCH_DIR
      );
      expect(Object.keys(policy.roles).sort()).toEqual(["admin", "analyst", "public_viewer"]);
      expect(policy.roles.admin).toMatchObject({ allowPii: true, canReadAudit: true, rank: 30 });
    });

    it.each([
      ["reserved name", { roles: { system: { tables: [] } } }],
      ["reserved name", { roles: { unauthenticated: { tables: [] } } }],
      ["malformed name", { roles: { "Finance Team": { tables: [] } } }],
      ["unknown role in adhoc_sql", { roles: {}, adhoc_sql: { allowed_roles: ["ghost"] } }],
      [
        "unknown role in a template",
        {
          roles: {},
          templates: [
            { name: "t_one", description: "test template", allowed_roles: ["ghost"], sql: "SELECT 1 AS x" },
          ],
        },
      ],
      [
        "custom postgres role without pg_role",
        { engine: { type: "postgres" }, roles: { finance_analyst: { tables: ["invoices"] } } },
      ],
      [
        "too many roles",
        {
          roles: Object.fromEntries(
            Array.from({ length: 33 }, (_, i) => [`role_${i}`, { tables: [] }])
          ),
        },
      ],
    ])("rejects %s", (_label, doc) => {
      expect(() => resolvePolicyObject({ version: 1, ...doc }, SCRATCH_DIR)).toThrow(
        /PolicyValidationError/
      );
    });
  });

  describe("end to end on SQLite", () => {
    let instance: SecureMcpServerInstance;
    let prevKeys: string | undefined;

    beforeAll(async () => {
      prevKeys = process.env.MCP_SECURE_DB_API_KEYS;
      process.env.MCP_SECURE_DB_API_KEYS = JSON.stringify([
        { token: FINANCE_KEY, principal: "fin@corp.example", role: "finance_analyst" },
        { token: AUDITOR_KEY, principal: "audit@corp.example", role: "auditor" },
        { token: GHOST_KEY, principal: "ghost@corp.example", role: "ghost_role" },
      ]);
      instance = createSecureMcpServer({ policy: resolvePolicyObject(policyDoc(), SCRATCH_DIR) });
      await instance.validateTemplates();
    });

    afterAll(async () => {
      await instance.engine.close();
      if (prevKeys === undefined) delete process.env.MCP_SECURE_DB_API_KEYS;
      else process.env.MCP_SECURE_DB_API_KEYS = prevKeys;
    });

    it("exposes tools from the custom role's capabilities", async () => {
      expect(await toolNames(instance, FINANCE_KEY)).toEqual(
        [
          "describe_table",
          "execute_analytical_sql",
          "invoice_totals",
          "list_tables",
          "verify_query_safety",
          "whoami",
        ].sort()
      );
      const auditorTools = await toolNames(instance, AUDITOR_KEY);
      expect(auditorTools).toContain("get_security_audit_log");
      expect(auditorTools).not.toContain("execute_analytical_sql");
    });

    it("an API key for a role the policy does not define fails closed", async () => {
      expect(await toolNames(instance, GHOST_KEY)).toEqual(["whoami"]);
      const who = await rpc(instance, "tools/call", { name: "whoami", arguments: {} }, GHOST_KEY);
      expect(who.result.content[0].text).toMatch(/not defined in the active policy/);
    });

    it("the custom role reads only its own tables, including PII it was granted", async () => {
      const ok = await rpc(
        instance,
        "tools/call",
        { name: "execute_analytical_sql", arguments: { query: "SELECT id, payer_email FROM invoices ORDER BY id" } },
        FINANCE_KEY
      );
      expect(ok.result.isError).toBeUndefined();
      expect(JSON.parse(ok.result.content[0].text).rows[0].payer_email).toBe("a@pay.example.com");

      const denied = await rpc(
        instance,
        "tools/call",
        { name: "execute_analytical_sql", arguments: { query: "SELECT id FROM products" } },
        FINANCE_KEY
      );
      expect(denied.result.isError).toBe(true);

      const tmpl = await rpc(instance, "tools/call", { name: "invoice_totals", arguments: {} }, FINANCE_KEY);
      expect(JSON.parse(tmpl.result.content[0].text).rowCount).toBe(2);
    });

    it("catalog visibility follows the role's grants", () => {
      expect(instance.engine.getTables("finance_analyst").map((t) => t.name)).toEqual(["invoices"]);
      expect(instance.engine.getTables("analyst").map((t) => t.name)).toEqual(["products"]);
    });

    it("applies the custom role's own rate limit", async () => {
      const call = () =>
        rpc(
          instance,
          "tools/call",
          { name: "execute_analytical_sql", arguments: { query: "SELECT id FROM invoices" } },
          FINANCE_KEY
        );
      // Earlier tests in this block used some of the 3 per-minute slots; keep calling until denied.
      let denied: any = null;
      for (let i = 0; i < 5 && !denied; i++) {
        const res = await call();
        if (res.result.isError && /RateLimit/i.test(res.result.content[0].text)) denied = res;
      }
      expect(denied).not.toBeNull();
    });

    it("/metrics accepts a custom role with can_read_audit and refuses others", async () => {
      const get = (token: string) =>
        instance.server.fetch(
          new Request("http://localhost/metrics", { headers: { authorization: `Bearer ${token}` } })
        );
      expect((await get(AUDITOR_KEY)).status).toBe(200);
      expect((await get(FINANCE_KEY)).status).toBe(403);
    });
  });

  describe("role resolution", () => {
    const rbac = new RBACManager({
      roleTools: {
        unauthenticated: ["whoami"],
        analyst: ["whoami"],
        finance_analyst: ["whoami", "execute_analytical_sql"],
      },
      roleRanks: { finance_analyst: 25 },
    });

    it("OAuth db:role:<name> grants pick the highest-ranked role the policy defines", () => {
      const ctx = rbac.resolveFromOAuth({
        permissions: ["db:execute:analytics", "db:role:finance_analyst", "db:role:ghost"],
        payload: { sub: "u1" },
      })!;
      expect(ctx.role).toBe("finance_analyst");
      expect(ctx.allowedTools).toContain("execute_analytical_sql");
    });

    it("stdio fails closed for a role the policy does not define", () => {
      expect(rbac.resolveStdioRole("finance_analyst").role).toBe("finance_analyst");
      expect(rbac.resolveStdioRole("ghost").role).toBe("unauthenticated");
    });

    it("the OAuth claim mapper emits db:role:<name> for custom roles", () => {
      const mapped = mapClaimsToIdentity(
        { sub: "u2", groups: ["fin", "viewers"] },
        {
          roleClaim: "groups",
          tenantClaim: "tenant_id",
          roleMap: { fin: "finance_analyst", viewers: "public_viewer" },
        }
      );
      expect(mapped.permissions).toEqual(["db:read:metadata", "db:role:finance_analyst"]);
    });

    it("server start rejects an OAuth role map that targets an undefined role", () => {
      const prev = { ...process.env };
      Object.assign(process.env, {
        MCP_SECURE_DB_OAUTH_ISSUER: "https://idp.example.com",
        MCP_SECURE_DB_OAUTH_JWKS_URL: "https://idp.example.com/keys",
        MCP_SECURE_DB_OAUTH_AUTHORIZATION_ENDPOINT: "https://idp.example.com/authorize",
        MCP_SECURE_DB_OAUTH_TOKEN_ENDPOINT: "https://idp.example.com/token",
        MCP_SECURE_DB_OAUTH_ROLE_MAP: JSON.stringify({ fin: "finance_analyst", x: "ghost" }),
      });
      try {
        expect(() =>
          createSecureMcpServer({ policy: resolvePolicyObject(policyDoc(), SCRATCH_DIR) })
        ).toThrow(/not defined in the policy: ghost/);
      } finally {
        for (const k of Object.keys(process.env)) {
          if (k.startsWith("MCP_SECURE_DB_OAUTH_") && !(k in prev)) delete process.env[k];
        }
      }
    });
  });
});
