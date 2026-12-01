/**
 * Live PostgreSQL row-level security check (needs docker/postgres/init/03-rls.sql).
 * Verifies that the verified tenant reaches PostgreSQL as the transaction-local
 * `app.tenant_id` setting and that RLS, not just the gateway, scopes rows.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { PostgresQueryEngine } from "../../src/database/postgres-adapter.js";
import { resolvePolicyObject } from "../../src/policy/loader.js";

describe("Live PostgreSQL RLS tenant isolation", () => {
  let engine: PostgresQueryEngine;

  beforeAll(async () => {
    const policy = resolvePolicyObject(
      {
        version: 1,
        engine: { type: "postgres", connection_string_env: "PG_TEST_URL", statement_timeout_ms: 3000 },
        tenant_isolation: { enabled: true, require_tenant_id: true },
        roles: {
          public_viewer: { tables: [] },
          analyst: { tables: ["tenant_reports"] },
          admin: { tables: ["tenant_reports"], bypass_tenant_requirement: true },
        },
      },
      process.cwd()
    );
    engine = new PostgresQueryEngine({
      connectionString: process.env.PG_TEST_URL!,
      roleTableAllowlist: policy.roleAllowedTables,
      policy,
      maxConnections: 3,
    });
    await engine.init();
  });

  afterAll(async () => {
    await engine.close();
  });

  it("returns only the caller's tenant rows, enforced by PostgreSQL RLS", async () => {
    const acme = await engine.executeQuery(
      "SELECT id, tenant_id FROM tenant_reports ORDER BY id",
      "analyst",
      "rls-acme",
      { tenantId: "tenant_acme" }
    );
    expect(acme.rows.map((r) => r.tenant_id)).toEqual(["tenant_acme", "tenant_acme"]);

    const globex = await engine.executeQuery(
      "SELECT id, tenant_id FROM tenant_reports ORDER BY id",
      "analyst",
      "rls-globex",
      { tenantId: "tenant_globex" }
    );
    expect(globex.rows.map((r) => r.tenant_id)).toEqual(["tenant_globex", "tenant_globex"]);
  });

  it("a filter on another tenant's id still returns nothing for the caller", async () => {
    const res = await engine.executeQuery(
      "SELECT id FROM tenant_reports WHERE tenant_id = 'tenant_globex'",
      "analyst",
      "rls-acme",
      { tenantId: "tenant_acme" }
    );
    expect(res.rowCount).toBe(0);
  });

  it("denies an analyst with no tenant, and lets an explicitly bypassing admin see all tenants", async () => {
    await expect(
      engine.executeQuery("SELECT id FROM tenant_reports", "analyst", "rls-none")
    ).rejects.toThrow(/tenant/i);

    const admin = await engine.executeQuery(
      "SELECT id FROM tenant_reports ORDER BY id",
      "admin",
      "rls-admin"
    );
    expect(admin.rowCount).toBe(4);
  });
});
