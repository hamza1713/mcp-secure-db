/**
 * Live PostgreSQL checks for Phase 2 M3 (PII masking and tokenization) and
 * M4 (minimum group size), end to end through the MCP server: validator,
 * READ ONLY transaction under SET LOCAL ROLE, post-processing, result policy.
 *
 * The masking role runs as mcp_admin because PostgreSQL needs SELECT on the
 * masked columns; the gateway validator is the control for those columns.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { resolvePolicyObject } from "../../src/policy/loader.js";
import { createSecureMcpServer, type SecureMcpServerInstance } from "../../src/index.js";
import { AuditLogger } from "../../src/database/audit.js";
import { callTool } from "../helpers/local-oauth.js";

const KEY_HEX = "1e".repeat(32);

const KEYS = [
  { token: "pg-masked-a", role: "masked_support", principal: "a@example.com", tenantId: "tenant_a" },
  { token: "pg-masked-b", role: "masked_support", principal: "b@example.com", tenantId: "tenant_b" },
  { token: "pg-plain", role: "plain_support", principal: "p@example.com", tenantId: "tenant_a" },
  { token: "pg-analyst", role: "analyst", principal: "an@example.com", tenantId: "tenant_a" },
  { token: "pg-admin", role: "admin", principal: "ad@example.com" },
];

function policy() {
  return resolvePolicyObject(
    {
      version: 1,
      engine: { type: "postgres", connection_string_env: "PG_TEST_URL", statement_timeout_ms: 3000, max_connections: 4 },
      adhoc_sql: { allowed_roles: ["analyst", "admin", "masked_support", "plain_support"] },
      roles: {
        public_viewer: { tables: [] },
        analyst: { tables: ["customers", "api_usage"], aggregate_only: true },
        admin: { tables: ["customers", "api_usage"] },
        masked_support: { tables: ["customers"], pg_role: "mcp_admin", pii_mode: "transform" },
        plain_support: { tables: ["customers"], pg_role: "mcp_admin" },
      },
      pii: {
        columns: { customers: ["billing_email", "stripe_customer_id"] },
        transforms: {
          "customers.billing_email": "email",
          "customers.stripe_customer_id": "tokenize",
        },
      },
      aggregates: {
        min_group_size: 3,
        tables: { customers: { entity_key: "id" }, api_usage: { entity_key: "customer_id" } },
      },
    },
    process.cwd()
  );
}

describe("Live PostgreSQL masking and minimum group size", () => {
  const saved: Record<string, string | undefined> = {};
  let inst: SecureMcpServerInstance;

  beforeAll(() => {
    for (const k of ["MCP_SECURE_DB_API_KEYS", "MCP_SECURE_DB_TOKENIZE_KEY"]) saved[k] = process.env[k];
    process.env.MCP_SECURE_DB_API_KEYS = JSON.stringify(KEYS);
    process.env.MCP_SECURE_DB_TOKENIZE_KEY = KEY_HEX;
    inst = createSecureMcpServer({
      oauth: null,
      audit: new AuditLogger({ enablePersistence: false }),
      policy: policy(),
    });
  });

  afterAll(async () => {
    await inst?.closeResources();
    await inst?.engine.close();
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });

  const run = async (query: string, key: string) => {
    const r = await callTool(inst, "execute_analytical_sql", { query }, key);
    return { r, body: r.isError ? null : JSON.parse(r.content[0].text) };
  };
  /** Runs a query that must succeed; on failure the assertion shows the server's error text. */
  const ok = async (query: string, key: string) => {
    const { r, body } = await run(query, key);
    expect(r.isError ? r.content[0].text : "ok").toBe("ok");
    return body;
  };

  describe("masking (M3)", () => {
    it("returns masked emails and per-tenant tokens, never raw values", async () => {
      const body = await ok(
        "SELECT id, name, billing_email, stripe_customer_id FROM customers ORDER BY id",
        "pg-masked-a"
      );
      expect(body.rowCount).toBe(5);
      expect(body.rows[0].billing_email).toBe("b***@acme.example.com");
      for (const row of body.rows) {
        expect(row.billing_email).toMatch(/^.\*\*\*@/);
        expect(row.stripe_customer_id).toMatch(/^tok_[A-Za-z0-9_-]{22}$/);
      }
      expect(JSON.stringify(body.rows)).not.toMatch(/cus_\d+/);
      expect(JSON.stringify(body.rows)).not.toContain("billing@acme");

      // Same value, same tenant: stable token. Different tenant: different token.
      const again = await ok("SELECT id, stripe_customer_id FROM customers ORDER BY id", "pg-masked-a");
      expect(again.rows[0].stripe_customer_id).toBe(body.rows[0].stripe_customer_id);
      const other = await ok("SELECT id, stripe_customer_id FROM customers ORDER BY id", "pg-masked-b");
      expect(other.rows[0].stripe_customer_id).not.toBe(body.rows[0].stripe_customer_id);
    });

    it.each([
      ["WHERE", "SELECT name FROM customers WHERE billing_email LIKE 'b%'"],
      ["ORDER BY", "SELECT name, billing_email FROM customers ORDER BY billing_email"],
      ["GROUP BY", "SELECT billing_email, COUNT(*) FROM customers GROUP BY billing_email"],
      ["function", "SELECT lower(billing_email) FROM customers"],
      ["subquery", "SELECT e FROM (SELECT billing_email AS e FROM customers) s"],
      ["DISTINCT", "SELECT DISTINCT billing_email FROM customers"],
    ])("refuses a masked column in %s on the live database", async (_label, sql) => {
      const { r } = await run(sql, "pg-masked-a");
      expect(r.isError).toBe(true);
    });

    it("still blocks PII for a role that did not opt in, even with a privileged pg_role", async () => {
      const { r } = await run("SELECT name, billing_email FROM customers", "pg-plain");
      expect(r.isError).toBe(true);
      const body = await ok("SELECT id, name FROM customers ORDER BY id", "pg-plain");
      expect(body.rowCount).toBe(5);
    });
  });

  describe("minimum group size (M4)", () => {
    it("withholds groups covering fewer than min_group_size entities", async () => {
      // Distinct customers per endpoint: inference 5, database 3, embeddings 2.
      const body = await ok(
        "SELECT endpoint, SUM(request_count) AS total FROM api_usage GROUP BY endpoint ORDER BY endpoint",
        "pg-analyst"
      );
      expect(body.columns).toEqual(["endpoint", "total"]);
      expect(body.rows.map((row: any) => row.endpoint)).toEqual(["/v1/database/query", "/v1/inference/agent"]);
      expect(body.suppressedGroups).toBe(1);
      // The hidden count is removed from the output (the echoed query still shows the rewrite).
      expect(JSON.stringify(body.rows)).not.toContain("__mcp_group_size");
    });

    it("suppresses a whole-table aggregate over too few entities", async () => {
      const body = await ok("SELECT COUNT(*) AS n FROM api_usage WHERE customer_id IN (1, 2)", "pg-analyst");
      expect(body.rows).toEqual([]);
      expect(body.suppressedGroups).toBe(1);
    });

    it("refuses row-level output, and grouping by the entity itself yields nothing", async () => {
      expect((await run("SELECT endpoint, request_count FROM api_usage", "pg-analyst")).r.isError).toBe(true);
      const body = await ok(
        "SELECT customer_id, SUM(request_count) AS t FROM api_usage GROUP BY customer_id",
        "pg-analyst"
      );
      expect(body.rows).toEqual([]);
      expect(body.suppressedGroups).toBe(5);
    });

    it("refuses window functions and value-collecting aggregates", async () => {
      expect(
        (await run("SELECT endpoint, COUNT(*) OVER () FROM api_usage GROUP BY endpoint", "pg-analyst")).r.isError
      ).toBe(true);
      expect(
        (await run("SELECT endpoint, string_agg(customer_id::text, ',') FROM api_usage GROUP BY endpoint", "pg-analyst")).r
          .isError
      ).toBe(true);
    });

    it("does not change results for roles without aggregate_only", async () => {
      const body = await ok("SELECT endpoint, request_count FROM api_usage ORDER BY id", "pg-admin");
      expect(body.rowCount).toBe(10);
      expect(body.suppressedGroups).toBeUndefined();
    });
  });
});
