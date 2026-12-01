/**
 * Phase 2 / M3: PII masking and tokenization instead of blocking (opt-in).
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { resolvePolicyObject } from "../src/policy/loader.js";
import { createSecureMcpServer, type SecureMcpServerInstance } from "../src/index.js";
import { AuditLogger } from "../src/database/audit.js";
import { SQLValidator } from "../src/security/validator.js";
import { PostgresAstValidator } from "../src/security/pg-ast-validator.js";
import {
  applyPiiTransforms,
  maskEmail,
  maskLast4,
  readTokenizeKey,
  Tokenizer,
} from "../src/security/pii-transform.js";
import { enforceResultPolicy } from "../src/security/result-policy.js";
import { callTool } from "./helpers/local-oauth.js";

const KEY_HEX = "0f".repeat(32);
const resolve = (doc: unknown) => resolvePolicyObject(doc, process.cwd());

function policyDoc(overrides: Record<string, unknown> = {}) {
  return {
    version: 1,
    roles: {
      public_viewer: { tables: ["customers"] },
      analyst: { tables: ["customers", "api_usage"], pii_mode: "transform" },
      admin: { tables: ["customers", "api_usage"] },
    },
    pii: {
      columns: { customers: ["billing_email", "stripe_customer_id"] },
      transforms: {
        "customers.billing_email": "email",
        "customers.stripe_customer_id": "tokenize",
      },
    },
    ...overrides,
  };
}

describe("masking functions", () => {
  it("masks emails and keeps the last four characters", () => {
    expect(maskEmail("billing@acme.example.com")).toBe("b***@acme.example.com");
    expect(maskEmail("not-an-email")).toBe("[REDACTED]");
    expect(maskLast4("4111111111111111")).toBe("****1111");
    expect(maskLast4("12")).toBe("****");
  });

  it("tokenizes stably per tenant and column, and differently across tenants", () => {
    const t = new Tokenizer(Buffer.from(KEY_HEX, "hex"));
    const a = t.token("customers", "stripe_customer_id", "cus_123", "tenant_a");
    expect(a).toMatch(/^tok_[A-Za-z0-9_-]{22}$/);
    expect(t.token("customers", "stripe_customer_id", "cus_123", "tenant_a")).toBe(a);
    expect(t.token("customers", "stripe_customer_id", "cus_123", "tenant_b")).not.toBe(a);
    expect(t.token("customers", "other_col", "cus_123", "tenant_a")).not.toBe(a);
    expect(t.token("customers", "stripe_customer_id", "cus_124", "tenant_a")).not.toBe(a);
  });

  it("requires a tokenize key of at least 32 bytes", () => {
    expect(readTokenizeKey({})).toBeNull();
    expect(() => readTokenizeKey({ MCP_SECURE_DB_TOKENIZE_KEY: "short" })).toThrow(/32 bytes/);
    expect(readTokenizeKey({ MCP_SECURE_DB_TOKENIZE_KEY: KEY_HEX })?.length).toBe(32);
  });

  it("fails closed when a masked column is missing or tokenize has no key", () => {
    const rows = [{ e: "a@b.co" }];
    expect(() =>
      applyPiiTransforms(["x"], rows, [{ output: "e", table: "t", column: "e", kind: "email" }])
    ).toThrow(/missing/);
    expect(() =>
      applyPiiTransforms(["e"], rows, [{ output: "e", table: "t", column: "e", kind: "tokenize" }])
    ).toThrow(/MCP_SECURE_DB_TOKENIZE_KEY/);
  });

  it("the result check still scans every column that was not masked", () => {
    expect(() =>
      enforceResultPolicy({
        role: "analyst",
        allowPii: false,
        columns: ["masked", "leak"],
        rows: [{ masked: "a***@x.co", leak: "real@example.com" }],
        transformedColumns: ["masked"],
      })
    ).toThrow(/email value detected in column 'leak'/);
  });
});

describe("policy", () => {
  it("masks only for opted-in roles, and an agent must opt in too", () => {
    const p = resolve(
      policyDoc({
        agents: { claude: {}, masked_agent: { pii_mode: "transform" } },
      })
    );
    expect(p.piiTransformRoles).toEqual(expect.arrayContaining(["analyst", "analyst~masked_agent"]));
    expect(p.piiTransformRoles).not.toContain("analyst~claude");
    expect(p.piiTransformRoles).not.toContain("public_viewer");
    // admin has raw PII (allow_pii default), so admin~masked_agent masks instead of reading raw.
    expect(p.piiTransformRoles).toContain("admin~masked_agent");
    expect(p.piiAccessRoles).not.toContain("admin~masked_agent");
    expect(p.pii.transforms.customers).toEqual({ billing_email: "email", stripe_customer_id: "tokenize" });
  });

  it("rejects bad transform keys and kinds", () => {
    expect(() => resolve(policyDoc({ pii: { transforms: { billing_email: "email" } } }))).toThrow(/pii\.transforms/);
    expect(() => resolve(policyDoc({ pii: { transforms: { "customers.x": "hash" } } }))).toThrow(
      /PolicyValidationError/
    );
  });
});

const transforms = { customers: { billing_email: "email" as const, stripe_customer_id: "tokenize" as const } };
const piiByTable = { customers: new Set(["billing_email", "stripe_customer_id"]) };
const roleTables = {
  unauthenticated: [],
  public_viewer: [],
  admin: [],
  analyst: ["customers", "api_usage"],
  viewer_x: ["customers"],
};

const SHARED_CASES: Array<[string, string, RegExp | null]> = [
  ["plain projection", "SELECT name, billing_email FROM customers ORDER BY id", null],
  ["aliased and qualified", "SELECT c.name, c.billing_email AS contact FROM customers c ORDER BY c.id", null],
  ["in WHERE", "SELECT name FROM customers WHERE billing_email LIKE 'a%'", /sensitive PII/],
  ["inside a function", "SELECT lower(billing_email) AS e FROM customers", /sensitive PII/],
  ["in ORDER BY", "SELECT name, billing_email FROM customers ORDER BY billing_email", /sensitive PII|can only be selected/],
  ["sorted by alias", "SELECT name, billing_email AS e FROM customers ORDER BY e", /can only be selected/],
  ["sorted by position", "SELECT name, billing_email FROM customers ORDER BY 2", /can only be selected/],
  ["grouped by alias", "SELECT billing_email AS e, COUNT(*) AS n FROM customers GROUP BY e", /can only be selected/],
  ["in a subquery", "SELECT name FROM customers WHERE id IN (SELECT id FROM customers WHERE billing_email = 'x')", /sensitive PII/],
  ["in a CTE", "WITH c AS (SELECT billing_email FROM customers) SELECT billing_email FROM c", /sensitive PII/],
  ["with UNION", "SELECT billing_email FROM customers UNION SELECT name FROM customers", /sensitive PII|UNION/],
  ["with DISTINCT", "SELECT DISTINCT billing_email FROM customers", /DISTINCT/],
  ["with OFFSET", "SELECT billing_email FROM customers LIMIT 5 OFFSET 2", /OFFSET/],
  ["two masked columns", "SELECT name, billing_email, stripe_customer_id FROM customers", null],
];

describe("SQLite validator", () => {
  const v = new SQLValidator({
    dialect: "sqlite",
    roleAllowedTables: roleTables,
    piiColumnsByTable: piiByTable,
    piiAccessRoles: [],
    piiTransformRoles: ["analyst"],
    piiTransforms: transforms,
  });

  it.each(SHARED_CASES)("%s", (_label, sql, error) => {
    const r = v.validate(sql, "analyst");
    if (error) {
      expect(r.valid).toBe(false);
      expect(r.violationReason).toMatch(error);
    } else {
      expect(r.violationReason).toBeUndefined();
      expect(r.valid).toBe(true);
      expect(r.transformedOutputs?.length).toBeGreaterThan(0);
    }
  });

  it("reports output names and kinds", () => {
    const r = v.validate("SELECT c.billing_email AS contact, stripe_customer_id FROM customers c ORDER BY c.id", "analyst");
    expect(r.transformedOutputs).toEqual([
      { output: "contact", table: "customers", column: "billing_email", kind: "email" },
      { output: "stripe_customer_id", table: "customers", column: "stripe_customer_id", kind: "tokenize" },
    ]);
    expect(r.orderedOutput).toBe(true);
  });

  it("does nothing for roles that did not opt in", () => {
    const r = v.validate("SELECT billing_email FROM customers", "viewer_x");
    expect(r.valid).toBe(false);
    expect(r.violationReason).toMatch(/sensitive PII/);
  });
});

describe("PostgreSQL validator", () => {
  const v = new PostgresAstValidator({
    roleAllowedTables: roleTables,
    piiColumnsByTable: piiByTable,
    piiAccessRoles: [],
    piiTransformRoles: ["analyst"],
    piiTransforms: transforms,
  });

  it.each(SHARED_CASES)("%s", (_label, sql, error) => {
    const r = v.validate(sql, "analyst");
    if (error) {
      expect(r.valid).toBe(false);
      expect(r.violationReason).toMatch(error);
    } else {
      expect(r.violationReason).toBeUndefined();
      expect(r.valid).toBe(true);
      expect(r.transformedOutputs?.length).toBeGreaterThan(0);
    }
  });
});

describe("end to end (SQLite)", () => {
  const KEYS = [
    { token: "m3-analyst", role: "analyst", principal: "a@example.com", tenantId: "tenant_a" },
    { token: "m3-analyst-b", role: "analyst", principal: "b@example.com", tenantId: "tenant_b" },
    { token: "m3-viewer", role: "public_viewer", principal: "v@example.com" },
  ];
  const saved: Record<string, string | undefined> = {};
  let inst: SecureMcpServerInstance;

  beforeAll(() => {
    for (const k of ["MCP_SECURE_DB_API_KEYS", "MCP_SECURE_DB_TOKENIZE_KEY"]) saved[k] = process.env[k];
    process.env.MCP_SECURE_DB_API_KEYS = JSON.stringify(KEYS);
    process.env.MCP_SECURE_DB_TOKENIZE_KEY = KEY_HEX;
    inst = createSecureMcpServer({
      oauth: null,
      audit: new AuditLogger({ enablePersistence: false }),
      policy: resolve(
        policyDoc({
          templates: [
            {
              name: "customer_contacts",
              description: "Customer names and contact emails",
              allowed_roles: ["analyst"],
              sql: "SELECT name, billing_email FROM customers ORDER BY id LIMIT 10",
            },
          ],
        })
      ),
    });
  });
  afterAll(async () => {
    await inst.closeResources();
    await inst.engine.close();
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });

  const run = async (query: string, key: string) => {
    const r = await callTool(inst, "execute_analytical_sql", { query }, key);
    return { r, body: r.isError ? null : JSON.parse(r.content[0].text) };
  };

  it("returns masked emails and per-tenant tokens to an opted-in role", async () => {
    const { body } = await run("SELECT name, billing_email, stripe_customer_id FROM customers ORDER BY id", "m3-analyst");
    expect(body.rowCount).toBe(5);
    for (const row of body.rows) {
      expect(row.billing_email).toMatch(/^.\*\*\*@/);
      expect(row.stripe_customer_id).toMatch(/^tok_/);
    }
    const { body: other } = await run("SELECT name, stripe_customer_id FROM customers ORDER BY id", "m3-analyst-b");
    expect(other.rows[0].stripe_customer_id).not.toBe(body.rows[0].stripe_customer_id);
    expect(JSON.stringify(body)).not.toMatch(/cus_[A-Za-z0-9]/);
  });

  it("still refuses masked columns anywhere but the SELECT list", async () => {
    const { r } = await run("SELECT name FROM customers WHERE billing_email LIKE 'b%'", "m3-analyst");
    expect(r.isError).toBe(true);
  });

  it("still blocks roles that did not opt in", async () => {
    const { r } = await run("SELECT name, billing_email FROM customers", "m3-viewer");
    expect(r.isError).toBe(true);
  });

  it("shows masked columns in describe_table for an opted-in role only", async () => {
    const forAnalyst = JSON.parse(
      (await callTool(inst, "describe_table", { table_name: "customers" }, "m3-analyst")).content[0].text
    );
    const cols = forAnalyst.columns ?? forAnalyst.schema?.columns ?? [];
    expect(cols.find((c: any) => c.name === "billing_email")?.masked).toBe("email");
    const forViewer = (await callTool(inst, "describe_table", { table_name: "customers" }, "m3-viewer")).content[0].text;
    expect(forViewer).not.toContain("billing_email");
  });

  it("masks template output too", async () => {
    const r = await callTool(inst, "customer_contacts", {}, "m3-analyst");
    expect(r.isError).toBeUndefined();
    const body = JSON.parse(r.content[0].text);
    expect(body.rows[0].billing_email).toMatch(/^.\*\*\*@/);
  });

  it("refuses to start with tokenize transforms but no key", () => {
    const keep = process.env.MCP_SECURE_DB_TOKENIZE_KEY;
    delete process.env.MCP_SECURE_DB_TOKENIZE_KEY;
    try {
      expect(() =>
        createSecureMcpServer({ oauth: null, audit: new AuditLogger({ enablePersistence: false }), policy: resolve(policyDoc()) })
      ).toThrow(/MCP_SECURE_DB_TOKENIZE_KEY/);
    } finally {
      process.env.MCP_SECURE_DB_TOKENIZE_KEY = keep;
    }
  });
});
