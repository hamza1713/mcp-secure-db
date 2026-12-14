/**
 * Phase 0 / P0-4: Aggregate-only privacy hardening (MIN/MAX block, filter allowlist,
 * Laplace DP noise / rounding, and per-(principal, table) privacy budgets).
 */
import { describe, it, expect, afterEach } from "vitest";
import { resolvePolicyObject } from "../src/policy/loader.js";
import { PostgresAstValidator } from "../src/security/pg-ast-validator.js";
import { SQLValidator } from "../src/security/validator.js";
import { applyAggregatePrivacyPostProcess } from "../src/security/group-size.js";
import { MemoryPrivacyBudgetStore } from "../src/security/privacy-budget.js";
import { createSecureMcpServer, type SecureMcpServerInstance } from "../src/server.js";
import { AuditLogger } from "../src/database/audit.js";
import { callTool } from "./helpers/local-oauth.js";

describe("Phase 0 P0-4: aggregate-only privacy hardening", () => {
  let instance: SecureMcpServerInstance | undefined;
  const prevApiKeys = process.env.MCP_SECURE_DB_API_KEYS;

  afterEach(async () => {
    await instance?.closeResources();
    await instance?.engine.close();
    instance = undefined;
    process.env.MCP_SECURE_DB_API_KEYS = prevApiKeys;
  });

  it("blocks MIN/MAX by default and enforces allowed_filter_columns in both dialects", () => {
    const common = {
      roleAllowedTables: {
        unauthenticated: [],
        public_viewer: [],
        analyst: ["customers", "api_usage"],
        admin: ["customers", "api_usage"],
      },
      aggregateOnlyRoles: ["analyst"],
      groupProtectedTables: { customers: "id", api_usage: "customer_id" },
      allowedAggregateFilterColumns: { customers: ["plan"] },
    };

    const sqliteDefault = new SQLValidator({ dialect: "sqlite", ...common });
    const pgDefault = new PostgresAstValidator(common);

    for (const v of [sqliteDefault, pgDefault]) {
      const minRes = v.validate("SELECT plan, MIN(id) AS min_id FROM customers GROUP BY plan", "analyst");
      expect(minRes.valid).toBe(false);
      expect(minRes.violationReason).toMatch(/allow_min_max/);

      const maxRes = v.validate("SELECT plan, MAX(id) AS max_id FROM customers GROUP BY plan", "analyst");
      expect(maxRes.valid).toBe(false);

      // Differencing filter on non-allowlisted column `id` is blocked
      const diffFilter = v.validate("SELECT COUNT(*) AS n FROM customers WHERE id <> 1", "analyst");
      expect(diffFilter.valid).toBe(false);
      expect(diffFilter.violationReason).toMatch(/allowed filter columns: plan/);

      // Filter on allowlisted `plan` passes
      const ok = v.validate("SELECT plan, COUNT(*) AS n FROM customers WHERE plan = 'pro' GROUP BY plan", "analyst");
      expect(ok.valid).toBe(true);
      expect(ok.groupByColumns).toEqual(["plan"]);
    }

    // Opting into allow_min_max permits MIN/MAX
    const sqliteMinMax = new SQLValidator({ dialect: "sqlite", ...common, allowMinMax: true });
    expect(
      sqliteMinMax.validate("SELECT plan, MIN(id) AS min_id FROM customers GROUP BY plan", "analyst").valid
    ).toBe(true);
  });

  it("applies deterministic rounding and Laplace DP noise without mutating GROUP BY columns", () => {
    const rowsRounding = [{ plan: "pro", n: 12 }, { plan: "starter", n: 13 }];
    applyAggregatePrivacyPostProcess(["plan", "n"], rowsRounding, {
      noiseMode: "rounding",
      countRoundingStep: 5,
      groupByColumns: new Set(["plan"]),
    });
    expect(rowsRounding).toEqual([{ plan: "pro", n: 10 }, { plan: "starter", n: 15 }]);

    const rowsLaplace = Array.from({ length: 20 }, () => ({ plan: "pro", n: 100 }));
    applyAggregatePrivacyPostProcess(["plan", "n"], rowsLaplace, {
      noiseMode: "laplace",
      epsilon: 1.0,
      groupByColumns: new Set(["plan"]),
    });
    for (const r of rowsLaplace) {
      expect(r.plan).toBe("pro");
      expect(Number.isInteger(r.n)).toBe(true);
      expect(r.n).toBeGreaterThanOrEqual(0);
    }
    expect(new Set(rowsLaplace.map((r) => r.n)).size).toBeGreaterThan(1);
  });

  it("enforces per-(principal, protected table) hourly privacy budget end-to-end", async () => {
    process.env.MCP_SECURE_DB_API_KEYS = JSON.stringify([
      { token: "key-agg", principal: "agg-user@corp.test", role: "analyst" },
    ]);

    const policy = resolvePolicyObject(
      {
        version: 1,
        roles: {
          public_viewer: { tables: ["customers"] },
          analyst: { tables: ["customers", "api_usage"], aggregate_only: true },
          admin: { tables: ["customers", "api_usage"] },
        },
        aggregates: {
          min_group_size: 2,
          noise_mode: "rounding",
          count_rounding_step: 5,
          privacy_budget_per_hour: 2,
          tables: {
            customers: { entity_key: "id", allowed_filter_columns: ["plan"] },
          },
        },
      },
      process.cwd()
    );

    const pbStore = new MemoryPrivacyBudgetStore();
    instance = createSecureMcpServer({
      policy,
      oauth: null,
      privacyBudgetStore: pbStore,
      audit: new AuditLogger({ enablePersistence: false }),
    });

    const sql = "SELECT plan, COUNT(*) AS n FROM customers GROUP BY plan";
    const r1 = await callTool(instance, "execute_analytical_sql", { query: sql }, "key-agg");
    expect(r1.isError).toBeUndefined();
    const r2 = await callTool(instance, "execute_analytical_sql", { query: sql }, "key-agg");
    expect(r2.isError).toBeUndefined();
    const r3 = await callTool(instance, "execute_analytical_sql", { query: sql }, "key-agg");
    expect(r3.isError).toBe(true);
    expect(r3.content[0].text).toMatch(/PrivacyBudgetExceeded/);
  });
});
