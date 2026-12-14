/**
 * Phase 2 / M4: minimum group size for aggregate results.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { resolvePolicyObject } from "../src/policy/loader.js";
import { createSecureMcpServer, type SecureMcpServerInstance } from "../src/index.js";
import { AuditLogger } from "../src/database/audit.js";
import { SQLValidator } from "../src/security/validator.js";
import { PostgresAstValidator } from "../src/security/pg-ast-validator.js";
import { GROUP_SIZE_COLUMN, suppressSmallGroups } from "../src/security/group-size.js";
import { callTool } from "./helpers/local-oauth.js";

const resolve = (doc: unknown) => resolvePolicyObject(doc, process.cwd());

function policyDoc(overrides: Record<string, unknown> = {}) {
  return {
    version: 1,
    roles: {
      public_viewer: { tables: ["customers"] },
      analyst: { tables: ["customers", "api_usage"], aggregate_only: true },
      admin: { tables: ["customers", "api_usage"] },
    },
    aggregates: {
      min_group_size: 3,
      tables: { customers: { entity_key: "id" }, api_usage: { entity_key: "customer_id" } },
    },
    ...overrides,
  };
}

describe("group suppression", () => {
  it("drops small groups and removes the hidden column", () => {
    const columns = ["endpoint", "n", GROUP_SIZE_COLUMN];
    const rows = [
      { endpoint: "a", n: 10, [GROUP_SIZE_COLUMN]: 5 },
      { endpoint: "b", n: 2, [GROUP_SIZE_COLUMN]: 2 },
      { endpoint: "c", n: 7, [GROUP_SIZE_COLUMN]: 3 },
      { endpoint: "d", n: 1, [GROUP_SIZE_COLUMN]: null },
    ];
    expect(suppressSmallGroups(columns, rows, GROUP_SIZE_COLUMN, 3)).toBe(2);
    expect(columns).toEqual(["endpoint", "n"]);
    expect(rows).toEqual([
      { endpoint: "a", n: 10 },
      { endpoint: "c", n: 7 },
    ]);
  });

  it("fails closed when the hidden column is missing", () => {
    expect(() => suppressSmallGroups(["x"], [{ x: 1 }], GROUP_SIZE_COLUMN, 3)).toThrow(/missing/);
  });
});

describe("policy", () => {
  it("applies aggregate_only from either the role or the agent", () => {
    const p = resolve(
      policyDoc({
        roles: { analyst: { tables: ["customers"] }, admin: { tables: ["customers"] } },
        agents: { reporter: { aggregate_only: true } },
      })
    );
    expect(p.aggregateOnlyRoles).toEqual(expect.arrayContaining(["analyst~reporter", "admin~reporter"]));
    expect(p.aggregateOnlyRoles).not.toContain("analyst");
    expect(p.aggregates).toMatchObject({
      minGroupSize: 3,
      allowMinMax: false,
      noiseMode: "none",
      tables: { customers: "id", api_usage: "customer_id" },
    });
  });

  it("has no effect without an aggregates section", () => {
    const p = resolve({ version: 1, roles: { analyst: { tables: ["customers"], aggregate_only: true } } });
    expect(p.aggregateOnlyRoles).toEqual([]);
    expect(() => resolve(policyDoc({ aggregates: { min_group_size: 1 } }))).toThrow(/PolicyValidationError/);
  });
});

const roleTables = {
  unauthenticated: [],
  public_viewer: [],
  admin: ["customers", "api_usage"],
  analyst: ["customers", "api_usage"],
};
const protectedTables = { customers: "id", api_usage: "customer_id" };

const CASES: Array<[string, string, RegExp | null]> = [
  ["grouped aggregates", "SELECT endpoint, SUM(request_count) AS total FROM api_usage GROUP BY endpoint", null],
  ["a whole-table aggregate", "SELECT COUNT(*) AS n, AVG(compute_ms) AS avg_ms FROM api_usage", null],
  ["arithmetic over aggregates", "SELECT plan, ROUND(AVG(id), 1) AS a FROM customers GROUP BY plan", null],
  ["row-level output", "SELECT endpoint, request_count FROM api_usage", /row-level/],
  ["a non-grouped column", "SELECT endpoint, customer_id, COUNT(*) AS n FROM api_usage GROUP BY endpoint", /row-level/],
  ["value-collecting aggregates", "SELECT plan, group_concat(name) AS names FROM customers GROUP BY plan", /row-level|allowlist/i],
  ["a protected table in a subquery", "SELECT COUNT(*) AS n FROM (SELECT customer_id FROM api_usage WHERE customer_id = 1) t", /outer FROM/],
  ["a protected table in a CTE", "WITH u AS (SELECT customer_id FROM api_usage) SELECT COUNT(*) AS n FROM u", /outer FROM/],
  ["two protected tables", "SELECT COUNT(*) AS n FROM api_usage u JOIN customers c ON c.id = u.customer_id", /at most one protected table/],
  ["UNION", "SELECT COUNT(*) AS n FROM api_usage UNION SELECT COUNT(*) AS n FROM api_usage", /UNION|outer FROM/],
  ["the reserved output name", `SELECT COUNT(*) AS ${GROUP_SIZE_COLUMN} FROM api_usage`, /reserved/],
];

describe.each([
  [
    "SQLite",
    () =>
      new SQLValidator({
        dialect: "sqlite",
        roleAllowedTables: roleTables,
        aggregateOnlyRoles: ["analyst"],
        groupProtectedTables: protectedTables,
      }),
  ],
  [
    "PostgreSQL",
    () =>
      new PostgresAstValidator({
        roleAllowedTables: roleTables,
        aggregateOnlyRoles: ["analyst"],
        groupProtectedTables: protectedTables,
      }),
  ],
])("%s validator", (_name, make) => {
  const v = make();

  it.each(CASES)("%s", (_label, sql, error) => {
    const r = v.validate(sql, "analyst");
    if (error) {
      expect(r.valid).toBe(false);
      expect(r.violationReason).toMatch(error);
    } else {
      expect(r.violationReason).toBeUndefined();
      expect(r.groupSizeColumn).toBe(GROUP_SIZE_COLUMN);
      expect(r.sanitizedQuery).toMatch(/COUNT\(DISTINCT\s+"?\w+"?\."?(id|customer_id)"?\)\s+AS\s+"?__mcp_group_size"?/i);
    }
  });

  it("leaves roles without aggregate_only alone", () => {
    const r = v.validate("SELECT endpoint, request_count FROM api_usage", "admin");
    expect(r.valid).toBe(true);
    expect(r.groupSizeColumn).toBeUndefined();
  });
});

describe("PostgreSQL insertion point", () => {
  const v = new PostgresAstValidator({
    roleAllowedTables: roleTables,
    aggregateOnlyRoles: ["analyst"],
    groupProtectedTables: protectedTables,
  });

  it("skips FROM inside functions and CTE bodies, and keeps the rest of the query unchanged", () => {
    const sql =
      "WITH d AS (SELECT 1 AS one FROM customers LIMIT 0) SELECT EXTRACT(YEAR FROM created_at::timestamp) AS y, COUNT(*) AS n FROM customers c GROUP BY EXTRACT(YEAR FROM created_at::timestamp)";
    const r = v.validate(sql, "analyst");
    // The CTE reads a protected table, so this is refused; the same query without it passes.
    expect(r.valid).toBe(false);
    const ok = v.validate(
      "SELECT EXTRACT(YEAR FROM created_at::timestamp) AS y, COUNT(*) AS n FROM customers c WHERE plan <> 'from' GROUP BY EXTRACT(YEAR FROM created_at::timestamp)",
      "analyst"
    );
    expect(ok.violationReason).toBeUndefined();
    expect(ok.sanitizedQuery).toContain(`COUNT(DISTINCT "c"."id") AS ${GROUP_SIZE_COLUMN} FROM customers c WHERE plan <> 'from'`);
  });

  // PostgreSQL 18 parse trees carry list byte offsets (rexpr_list_start/end,
  // list_start/end) that shift with the insertion; they must not cause a refusal.
  it.each([
    ["an IN list", "SELECT COUNT(*) AS n FROM api_usage WHERE customer_id IN (1, 2)"],
    ["an IN list with GROUP BY", "SELECT endpoint, SUM(request_count) AS t FROM api_usage WHERE customer_id IN (1, 2, 3) GROUP BY endpoint"],
    ["an ARRAY literal", "SELECT COUNT(*) AS n FROM api_usage WHERE customer_id = ANY (ARRAY[1, 2])"],
  ])("accepts %s in WHERE", (_label, sql) => {
    const r = v.validate(sql, "analyst");
    expect(r.violationReason).toBeUndefined();
    expect(r.groupSizeColumn).toBe(GROUP_SIZE_COLUMN);
    expect(r.sanitizedQuery).toContain(`COUNT(DISTINCT "api_usage"."customer_id") AS ${GROUP_SIZE_COLUMN} FROM api_usage WHERE`);
  });
});

describe("end to end (SQLite)", () => {
  const KEYS = [
    { token: "m4-analyst", role: "analyst", principal: "a@example.com" },
    { token: "m4-admin", role: "admin", principal: "b@example.com" },
  ];
  let saved: string | undefined;
  let inst: SecureMcpServerInstance;

  beforeAll(() => {
    saved = process.env.MCP_SECURE_DB_API_KEYS;
    process.env.MCP_SECURE_DB_API_KEYS = JSON.stringify(KEYS);
    inst = createSecureMcpServer({
      oauth: null,
      audit: new AuditLogger({ enablePersistence: false }),
      policy: resolve(
        policyDoc({
          templates: [
            {
              name: "usage_rows",
              description: "Raw usage rows",
              allowed_roles: ["analyst", "admin"],
              sql: "SELECT endpoint, request_count FROM api_usage ORDER BY id LIMIT 20",
            },
          ],
        })
      ),
    });
  });
  afterAll(async () => {
    await inst.closeResources();
    await inst.engine.close();
    if (saved === undefined) delete process.env.MCP_SECURE_DB_API_KEYS;
    else process.env.MCP_SECURE_DB_API_KEYS = saved;
  });

  const run = async (query: string, key = "m4-analyst") => {
    const r = await callTool(inst, "execute_analytical_sql", { query }, key);
    return { r, body: r.isError ? null : JSON.parse(r.content[0].text) };
  };

  it("withholds groups covering fewer than min_group_size entities", async () => {
    // Distinct customers per endpoint: inference 5, database 3, embeddings 2.
    const { body } = await run(
      "SELECT endpoint, SUM(request_count) AS total FROM api_usage GROUP BY endpoint ORDER BY endpoint"
    );
    expect(body.columns).toEqual(["endpoint", "total"]);
    expect(body.rows.map((r: any) => r.endpoint)).toEqual(["/v1/database/query", "/v1/inference/agent"]);
    expect(body.suppressedGroups).toBe(1);
  });

  it("suppresses a whole-table aggregate over too few entities", async () => {
    const { body } = await run("SELECT COUNT(*) AS n FROM api_usage WHERE customer_id IN (1, 2)");
    expect(body.rows).toEqual([]);
    expect(body.suppressedGroups).toBe(1);
  });

  it("refuses row-level queries and grouping by the entity itself yields nothing", async () => {
    expect((await run("SELECT endpoint, request_count FROM api_usage")).r.isError).toBe(true);
    const { body } = await run("SELECT customer_id, SUM(request_count) AS t FROM api_usage GROUP BY customer_id");
    expect(body.rows).toEqual([]);
    expect(body.suppressedGroups).toBe(5);
  });

  it("refuses protected-table templates for aggregate-only callers but not for others", async () => {
    expect((await callTool(inst, "usage_rows", {}, "m4-analyst")).isError).toBe(true);
    expect((await callTool(inst, "usage_rows", {}, "m4-admin")).isError).toBeUndefined();
  });

  it("does not change results for roles without aggregate_only", async () => {
    const { body } = await run("SELECT endpoint, request_count FROM api_usage ORDER BY id", "m4-admin");
    expect(body.rowCount).toBe(10);
    expect(body.suppressedGroups).toBeUndefined();
  });
});
