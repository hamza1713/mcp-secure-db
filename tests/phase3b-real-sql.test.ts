/**
 * Phase 3B B3: SQL that real analysts write on real schemas (found by running Pagila and
 * Chinook through the gateway). Window functions and common aggregates are allowed;
 * personal-data and aggregate-only rules still apply inside them; containment and
 * full-text operators stay denied unless a deployment opts in; JSON arrows and regex never.
 */
import { describe, expect, it } from "vitest";
import { PostgresAstValidator } from "../src/security/pg-ast-validator.js";
import { PolicyFileSchema } from "../src/policy/schema.js";

const roleTables = {
  unauthenticated: [],
  public_viewer: [],
  admin: ["customers", "api_usage"],
  analyst: ["customers", "api_usage"],
  auditor: ["customers", "api_usage"],
};

const make = (allowedOperators: string[] = []) =>
  new PostgresAstValidator({
    roleAllowedTables: roleTables,
    aggregateOnlyRoles: ["auditor"],
    groupProtectedTables: { customers: "id", api_usage: "customer_id" },
    allowedOperators,
  });

const ok = (v: PostgresAstValidator, sql: string, role = "analyst") => {
  const r = v.validate(sql, role);
  expect(r.violationReason).toBeUndefined();
  expect(r.valid).toBe(true);
};
const refused = (v: PostgresAstValidator, sql: string, error: RegExp, role = "analyst") => {
  const r = v.validate(sql, role);
  expect(r.valid).toBe(false);
  expect(r.violationReason).toMatch(error);
};

describe("B3 analyst SQL that real schemas need", () => {
  const v = make();

  it.each([
    ["LAG over a CTE", "WITH m AS (SELECT date_trunc('month', date) AS mo, SUM(request_count) AS n FROM api_usage GROUP BY 1) SELECT mo, n, n - LAG(n) OVER (ORDER BY mo) AS change FROM m"],
    ["RANK", "SELECT plan, COUNT(*) AS n, RANK() OVER (ORDER BY COUNT(*) DESC) AS r FROM customers GROUP BY plan"],
    ["ROW_NUMBER per partition", "SELECT endpoint, request_count, ROW_NUMBER() OVER (PARTITION BY endpoint ORDER BY request_count DESC) AS rn FROM api_usage"],
    ["string_agg", "SELECT plan, string_agg(name, ', ' ORDER BY name) AS names FROM customers GROUP BY plan"],
    ["percentile_cont", "SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY compute_ms) AS median FROM api_usage"],
    ["ceil, floor, mod, concat", "SELECT ceil(compute_ms / 1000.0) AS s, floor(request_count / 10) AS t, mod(id, 2) AS odd, concat(endpoint, '!') AS e FROM api_usage"],
    ["age and make_date", "SELECT age(created_at) AS how_old, make_date(2026, 1, 1) AS start FROM customers"],
    ["split_part and initcap", "SELECT initcap(split_part(endpoint, '/', 2)) AS area FROM api_usage"],
  ])("allows %s", (_l, sql) => ok(v, sql));

  it("still refuses personal data inside the new functions", () => {
    refused(v, "SELECT string_agg(billing_email, ', ') AS emails FROM customers", /PII/);
    refused(v, "SELECT LAG(billing_email) OVER (ORDER BY id) AS prev FROM customers", /PII/);
    refused(v, "SELECT concat(name, billing_email) AS x FROM customers", /PII/);
  });

  it("aggregate-only roles still refuse window functions and value-collecting aggregates", () => {
    refused(v, "SELECT plan, COUNT(*) AS n, RANK() OVER (ORDER BY COUNT(*) DESC) AS r FROM customers GROUP BY plan", /Aggregate-only/, "auditor");
    refused(v, "SELECT plan, string_agg(name, ', ') AS names FROM customers GROUP BY plan", /Aggregate-only/, "auditor");
    ok(v, "SELECT plan, COUNT(*) AS n FROM customers GROUP BY plan", "auditor");
  });

  it("keeps hashing, row generators and regex functions out", () => {
    for (const fn of ["md5(name)", "sha256(name::bytea)", "generate_series(1, 10)", "regexp_replace(name, 'a', 'b')"]) {
      refused(v, `SELECT ${fn} AS x FROM customers`, /not in the permitted PostgreSQL function allowlist|forbidden/);
    }
  });
});

describe("B3 operator opt-in", () => {
  it("denies containment and full-text operators by default, with a hint", () => {
    const v = make();
    refused(v, "SELECT id FROM api_usage WHERE ARRAY[endpoint] @> ARRAY['/v1']", /'@>' is not permitted \(a deployment can allow it/);
    refused(v, "SELECT id FROM api_usage WHERE to_tsvector(endpoint) @@ to_tsquery('v1')", /'@@' is not permitted/);
  });

  it("allows them when the deployment opts in", () => {
    const v = make(["@>", "<@", "@@"]);
    ok(v, "SELECT id FROM api_usage WHERE ARRAY[endpoint] @> ARRAY['/v1']");
    ok(v, "SELECT id FROM api_usage WHERE ARRAY['/v1'] <@ ARRAY[endpoint]");
    ok(v, "SELECT id FROM api_usage WHERE to_tsvector(endpoint) @@ to_tsquery('v1')");
  });

  it("never allows JSON arrows or regex, whatever the options say", () => {
    const v = make(["->>", "~", "@>"] as string[]);
    refused(v, "SELECT endpoint::jsonb ->> 'a' AS x FROM api_usage", /'->>' is not permitted\.$/);
    refused(v, "SELECT id FROM api_usage WHERE endpoint ~ 'v1'", /'~' is not permitted\.$/);
  });

  it("the policy accepts only the three opt-in operators", () => {
    const base = { version: 1, roles: { analyst: { tables: ["t"] } } };
    expect(PolicyFileSchema.safeParse({ ...base, adhoc_sql: { allow_operators: ["@>", "@@"] } }).success).toBe(true);
    expect(PolicyFileSchema.safeParse({ ...base, adhoc_sql: { allow_operators: ["->>"] } }).success).toBe(false);
  });
});
