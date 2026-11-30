/**
 * Live PostgreSQL checks for custom policy roles: the role's pg_role is used for
 * SET LOCAL ROLE, and startup fails when the gateway user cannot assume it.
 */
import { describe, it, expect } from "vitest";
import { PostgresQueryEngine } from "../../src/database/postgres-adapter.js";
import { resolvePolicyObject } from "../../src/policy/loader.js";

function engineFor(customPgRole: string) {
  const policy = resolvePolicyObject(
    {
      version: 1,
      engine: { type: "postgres", connection_string_env: "PG_TEST_URL", statement_timeout_ms: 3000 },
      adhoc_sql: { allowed_roles: ["analyst", "admin", "support_agent"] },
      roles: {
        public_viewer: { tables: [] },
        analyst: { tables: ["customers"] },
        admin: { tables: ["customers"] },
        // Custom role mapped onto the existing least-privilege analyst DB role
        support_agent: { tables: ["customers"], pg_role: customPgRole },
      },
    },
    process.cwd()
  );
  return new PostgresQueryEngine({
    connectionString: process.env.PG_TEST_URL!,
    roleTableAllowlist: policy.roleAllowedTables,
    policy,
    maxConnections: 2,
  });
}

describe("Live PostgreSQL custom roles", () => {
  it("runs a custom role's queries under its pg_role, with database grants still enforced", async () => {
    const engine = engineFor("mcp_analyst");
    try {
      await engine.init();
      const res = await engine.executeQuery(
        "SELECT id, name FROM customers ORDER BY id",
        "support_agent",
        "support-1"
      );
      expect(res.rowCount).toBe(5);

      // The transaction switches to the custom role's pg_role
      expect(engine.buildSessionInitSql("support_agent")).toContain(
        "SET LOCAL ROLE mcp_analyst"
      );
    } finally {
      await engine.close();
    }
  });

  it("fails startup when the gateway user cannot assume a custom role's pg_role", async () => {
    const engine = engineFor("mcp_does_not_exist");
    try {
      await expect(engine.init()).rejects.toThrow(/not a member of PostgreSQL role\(s\) mcp_does_not_exist/);
    } finally {
      await engine.close();
    }
  });
});
