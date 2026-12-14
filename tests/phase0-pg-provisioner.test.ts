/**
 * Phase 0 / P0-3: PostgreSQL DB-enforced masked views, session search_path, and DDL provisioner.
 */
import { describe, it, expect } from "vitest";
import { resolvePolicyObject } from "../src/policy/loader.js";
import {
  generatePostgresRoleProvisioningSql,
  maskedSchemaForPgRole,
} from "../src/database/pg-role-provisioner.js";
import { PostgresQueryEngine } from "../src/database/postgres-adapter.js";
import { DEFAULT_TABLE_METADATA } from "../src/database/seed.js";

describe("Phase 0 P0-3: PostgreSQL role provisioner & masked search_path", () => {
  const policy = resolvePolicyObject(
    {
      version: 1,
      engine: { type: "postgres", allowed_schemas: ["public"] },
      roles: {
        public_viewer: { tables: ["customers"], pg_role: "mcp_viewer" },
        analyst: {
          tables: ["customers", "api_usage"],
          pg_role: "mcp_analyst_masked",
          pii_mode: "transform",
        },
        admin: { tables: ["customers", "api_usage"], pg_role: "mcp_admin", allow_pii: true },
      },
      pii: {
        columns: { customers: ["billing_email", "stripe_customer_id"] },
        transforms: {
          "customers.billing_email": "email",
          "customers.stripe_customer_id": "last4",
        },
      },
    },
    process.cwd()
  );

  it("generates column-restricted grants for block roles and masked views for transform roles", () => {
    const ddl = generatePostgresRoleProvisioningSql(policy, {
      tableMetadata: DEFAULT_TABLE_METADATA,
    });

    // Block role gets non-PII columns only
    expect(ddl).toContain('GRANT SELECT ("id", "name", "plan", "created_at") ON "public"."customers" TO "mcp_viewer";');

    // Transform role gets masked view schema, REVOKE on raw table, and masked SELECT on view
    expect(ddl).toContain('CREATE SCHEMA IF NOT EXISTS "mcp_masked_mcp_analyst_masked";');
    expect(ddl).toContain('CREATE OR REPLACE VIEW "mcp_masked_mcp_analyst_masked"."customers" AS');
    expect(ddl).toContain("regexp_replace(\"billing_email\"::text");
    expect(ddl).toContain("'***' || right(\"stripe_customer_id\"::text, 4)");
    expect(ddl).toContain('REVOKE ALL ON "public"."customers" FROM "mcp_analyst_masked";');
    expect(ddl).toContain('GRANT SELECT ON "mcp_masked_mcp_analyst_masked"."customers" TO "mcp_analyst_masked";');

    // Admin gets full table SELECT
    expect(ddl).toContain('GRANT SELECT ON "public"."customers" TO "mcp_admin";');
  });

  it("prepends masked schema ahead of allowedSchemas in PostgreSQL buildSessionInitSql for transform grants", () => {
    const pgEngine = new PostgresQueryEngine({
      connectionString: "postgres://user:pass@localhost:5432/db",
      policy,
    });
    const analystInit = pgEngine.buildSessionInitSql("analyst");
    expect(analystInit).toContain(
      `SET LOCAL search_path = "${maskedSchemaForPgRole("mcp_analyst_masked")}", "public", pg_temp`
    );

    const adminInit = pgEngine.buildSessionInitSql("admin");
    expect(adminInit).toContain('SET LOCAL search_path = "public", pg_temp');
  });
});
