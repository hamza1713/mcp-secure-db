/**
 * Phase 0 / P0-3: PostgreSQL DB-enforced masked views, session search_path, and DDL provisioner.
 */
import { describe, it, expect } from "vitest";
import { resolvePolicyObject } from "../src/policy/loader.js";
import {
  maskedSchemaForPgRole,
} from "../src/database/pg-role-provisioner.js";
import { PostgresQueryEngine } from "../src/database/postgres-adapter.js";
import { compareAccess } from "../src/database/pg-access-diff.js";
import type { Catalog } from "../src/database/pg-access-catalog.js";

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

  const catalog: Catalog = {
    database: "example", login: "gateway", fingerprint: "a".repeat(32), roles: [],
    relations: [{ schema: "public", name: "orders", oid: 123, kind: "r", owner: "dba",
      rls: false, policies: "", definition: null, columns: [
        { name: "id", type: "integer" }, { name: "secret", type: "text" },
      ] }],
  };
  const restricted = resolvePolicyObject({
    version: 1, engine: { type: "postgres" },
    roles: { analyst: { tables: ["orders"], pg_role: "reader" }, public_viewer: { tables: [] }, admin: { tables: [] } },
    pii: { columns: { orders: ["secret"] } },
  }, process.cwd());

  it("limits unfamiliar tables to classified columns and never edits PUBLIC", () => {
    const { sql } = compareAccess(restricted, catalog);
    expect(sql).toContain('GRANT SELECT ("id") ON "public"."orders" TO "reader"');
    expect(sql).not.toContain("FROM PUBLIC");
    expect(() => compareAccess(restricted, { ...catalog, relations: [] })).toThrow(/Missing/);
  });

  it("refuses shared roles and reconciles a dedicated role after policy tightening", () => {
    const role = { name: "reader", managed: false, member: true, unsafe: false,
      writes: false, schemas: ["public"], reads: { "123": ["id", "secret"] } };
    expect(compareAccess(restricted, { ...catalog, roles: [role] }).conflicts).toHaveLength(1);
    role.managed = true;
    expect(compareAccess(restricted, { ...catalog, roles: [role] }).sql).toContain("REVOKE SELECT");
    role.reads["123"] = ["id"];
    expect(compareAccess(restricted, { ...catalog, roles: [role] }).changed.size).toBe(0);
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
