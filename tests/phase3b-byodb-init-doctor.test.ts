/**
 * Phase 3B B1/B2: connect an existing PostgreSQL database.
 *  - checkPostgresLogin ("--doctor") fails closed on logins that could write, own, create
 *    or bypass grants, and checks the roles the gateway switches into;
 *  - runInit ("--init") writes a draft policy and a least-privilege setup script;
 *  - single-login mode (engine.role_switching: false) runs without SET LOCAL ROLE.
 */
import { describe, expect, it } from "vitest";
import { parse } from "yaml";
import { checkPostgresLogin, formatLoginReport } from "../src/database/pg-login-check.js";
import { runInit } from "../src/database/pg-init.js";
import { PolicyFileSchema } from "../src/policy/schema.js";
import { resolvePolicyObject } from "../src/policy/loader.js";
import { PostgresQueryEngine } from "../src/database/postgres-adapter.js";

interface FakeLogin {
  rolsuper?: boolean;
  rolbypassrls?: boolean;
  rolcreaterole?: boolean;
  rolinherit?: boolean;
  readOnly?: boolean;
  builtinMember?: string[];
  owned?: string[];
  writable?: string[];
  creatable?: string[];
  readableCount?: number;
  roles?: Record<string, { member: boolean; writable?: string }>;
}

/** Answers the catalog queries the check sends, from a description of the login. */
function fakeDb(login: FakeLogin) {
  return {
    async query(sql: string, params: unknown[] = []) {
      const rows = (r: unknown[]) => ({ rows: r });
      if (sql.includes("rolsuper, r.rolbypassrls")) {
        return rows([
          {
            user: "gw",
            database: "shop",
            version: "17.2",
            rolsuper: !!login.rolsuper,
            rolbypassrls: !!login.rolbypassrls,
            rolreplication: false,
            rolcreaterole: !!login.rolcreaterole,
            rolcreatedb: false,
            rolinherit: login.rolinherit ?? false,
            read_only: login.readOnly === false ? "off" : "on",
          },
        ]);
      }
      if (sql.includes("WHERE rolname = $1") && sql.includes("'MEMBER') AS member FROM")) {
        return rows(login.builtinMember?.includes(String(params[0])) ? [{ member: true }] : [{ member: false }]);
      }
      if (sql.includes("c.relowner, 'MEMBER')") && !sql.includes("r.oid")) return rows((login.owned ?? []).map((name) => ({ name })));
      if (sql.includes("has_table_privilege(current_user, c.oid, 'INSERT")) return rows((login.writable ?? []).map((name) => ({ name })));
      if (sql.includes("has_schema_privilege")) return rows((login.creatable ?? []).map((name) => ({ name })));
      if (sql.includes("unnest($1::text[])")) return rows([]);
      if (sql.includes("FROM pg_catalog.pg_roles r WHERE r.rolname = $1")) {
        const r = login.roles?.[String(params[0])];
        return rows(r ? [{ exists: true, member: r.member, super: false, bypass: false, writable: r.writable ?? null }] : []);
      }
      if (sql.includes("count(*)::text AS n")) return rows([{ n: String(login.readableCount ?? 10) }]);
      throw new Error(`unexpected query: ${sql.slice(0, 80)}`);
    },
  };
}

const codes = (r: { findings: Array<{ level: string; code: string }> }, level: string) =>
  r.findings.filter((f) => f.level === level).map((f) => f.code);

describe("B2 login safety check", () => {
  it("passes a least-privilege gateway login that can switch into read-only roles", async () => {
    const r = await checkPostgresLogin(
      fakeDb({ roles: { mcp_analyst: { member: true }, mcp_admin: { member: true } } }) as any,
      { schemas: ["public"], mode: "roles", targetRoles: ["mcp_analyst", "mcp_admin"] }
    );
    expect(r.ok).toBe(true);
    expect(codes(r, "fail")).toEqual([]);
    expect(formatLoginReport(r)).toContain("safe to use");
  });

  it("refuses a superuser with one clear finding", async () => {
    const r = await checkPostgresLogin(fakeDb({ rolsuper: true }) as any, { schemas: ["public"], mode: "roles" });
    expect(r.ok).toBe(false);
    expect(codes(r, "fail")).toEqual(["superuser"]);
    expect(formatLoginReport(r)).toContain("NOT safe");
  });

  it.each([
    ["bypasses row-level security", { rolbypassrls: true }, "bypass_rls"],
    ["can create roles", { rolcreaterole: true }, "create_role"],
    ["is in pg_write_all_data", { builtinMember: ["pg_write_all_data"] }, "member_pg_write_all_data"],
    ["can run server programs", { builtinMember: ["pg_execute_server_program"] }, "member_pg_execute_server_program"],
    ["owns tables", { owned: ["public.orders"] }, "owns_tables"],
    ["may write a table", { writable: ["public.orders"] }, "can_write"],
    ["can create objects in the schema", { creatable: ["public"] }, "can_create"],
  ])("refuses a login that %s", async (_l, login, code) => {
    const r = await checkPostgresLogin(fakeDb(login as FakeLogin) as any, { schemas: ["public"], mode: "single_login" });
    expect(r.ok).toBe(false);
    expect(codes(r, "fail")).toContain(code);
  });

  it("refuses per-query roles that are missing, not granted, or can write", async () => {
    const r = await checkPostgresLogin(
      fakeDb({ roles: { mcp_analyst: { member: false }, mcp_admin: { member: true, writable: "public.orders" } } }) as any,
      { schemas: ["public"], mode: "roles", targetRoles: ["mcp_analyst", "mcp_admin", "mcp_ghost"] }
    );
    expect(codes(r, "fail").sort()).toEqual(["role_can_write", "role_missing", "role_not_granted"]);
  });

  it("warns, without failing, about softer risks and single-login mode", async () => {
    const r = await checkPostgresLogin(
      fakeDb({ readOnly: false, builtinMember: ["pg_read_all_data"], readableCount: 0 }) as any,
      { schemas: ["public"], mode: "single_login" }
    );
    expect(r.ok).toBe(true);
    expect(codes(r, "warn")).toEqual(
      expect.arrayContaining(["member_pg_read_all_data", "not_read_only_default", "reads_nothing", "single_login_mode"])
    );
  });
});

describe("B1 init", () => {
  const catalogRows = [
    ["public", "customers", "r", "1500", "Paying customers", "id", "integer", null],
    ["public", "customers", "r", "1500", "Paying customers", "company_name", "text", null],
    ["public", "customers", "r", "1500", "Paying customers", "contact_email", "text", "Main contact"],
    ["public", "customers", "r", "1500", "Paying customers", "Phone", "text", null],
    ["public", "customers", "r", "1500", "Paying customers", "tenant_id", "text", null],
    ["public", "orders", "r", "9000", null, "id", "integer", null],
    ["public", "orders", "r", "9000", null, "notes", "text", null],
    ["public", "orders", "r", "9000", null, "tenant_id", "text", null],
    ["public", "monthly_sales", "v", "0", null, "month", "date", null],
    ["sales", "orders", "r", "5", null, "id", "integer", null],
    ["public", "Weird Name", "r", "1", null, "x", "integer", null],
  ].map(([schema, table_name, relkind, row_estimate, table_comment, column_name, data_type, column_comment]) => ({
    schema,
    table_name,
    relkind,
    row_estimate,
    table_comment,
    column_name,
    data_type,
    column_comment,
  }));

  function fakeInitDb(samples: Record<string, string[]> = {}, publicCreate: string[] = []) {
    const queries: string[] = [];
    return {
      queries,
      async query(sql: string) {
        queries.push(sql);
        if (sql.includes("current_user AS user, current_database()")) return { rows: [{ user: "owner", database: "shop" }] };
        if (sql.includes("pg_catalog.format_type")) return { rows: catalogRows };
        if (sql.includes("has_schema_privilege('public'")) return { rows: publicCreate.map((name) => ({ name })) };
        const col = /SELECT "([^"]+)"::text/.exec(sql)?.[1];
        if (col) return { rows: (samples[col] ?? []).map((v) => ({ v })) };
        throw new Error(`unexpected query: ${sql.slice(0, 60)}`);
      },
    };
  }

  const opts = { schemas: ["public", "sales"], mode: "roles" as const, samplePii: false, connectionStringEnv: "DATABASE_URL", generatedAt: "2026-12-02" };

  it("writes a valid draft policy with personal data flagged by name", async () => {
    const db = fakeInitDb();
    const r = await runInit(db as any, opts);
    expect(r.tables.map((t) => t.name)).toEqual(["customers", "monthly_sales", "orders"]);
    expect(r.skipped.map((s) => s.name)).toEqual(["public.Weird Name", "sales.orders"]);
    const doc = parse(r.policyYaml);
    expect(PolicyFileSchema.safeParse(doc).success).toBe(true);
    expect(doc.pii.columns).toEqual({ customers: ["contact_email", "Phone"] });
    expect(doc.roles.analyst).toMatchObject({ pg_role: "mcp_analyst", tables: ["customers", "orders"] });
    expect(doc.roles.analyst.views).toBeUndefined();
    expect(doc.roles.admin.views).toEqual(["monthly_sales"]);
    expect(r.policyYaml).toContain("Views (monthly_sales) are admin-only");
    expect(doc.roles.admin.allow_pii).toBe(true);
    expect(doc.engine.role_switching).toBe(true);
    expect(r.policyYaml).not.toMatch(/&a\d|\*a\d/); // no YAML anchors for reviewers to puzzle over
    expect(r.tenantColumnHint).toBe("tenant_id");
    expect(r.policyYaml).toContain("REVIEW BEFORE USE");
    expect(db.queries.some((q) => /::text AS v/.test(q))).toBe(false); // no data read without --sample-pii
  });

  it("never flags key columns, but does flag identity numbers and photos", async () => {
    const extra = [
      ["public", "staff", "r", "2", null, "address_id", "integer", null],
      ["public", "staff", "r", "2", null, "national_id", "text", null],
      ["public", "staff", "r", "2", null, "picture", "bytea", null],
      ["public", "staff", "r", "2", null, "store_id", "integer", null],
      ["public", "staff", "r", "2", null, "password", "text", null],
    ].map(([schema, table_name, relkind, row_estimate, table_comment, column_name, data_type, column_comment]) => ({
      schema, table_name, relkind, row_estimate, table_comment, column_name, data_type, column_comment,
    }));
    catalogRows.push(...extra);
    try {
      const r = await runInit(fakeInitDb() as any, opts);
      const staff = r.tables.find((t) => t.name === "staff")!;
      expect(staff.columns.filter((c) => c.pii).map((c) => c.name)).toEqual(["national_id", "picture", "password"]);
      expect(staff.columns.filter((c) => c.secret).map((c) => c.name)).toEqual(["password"]);
      // Admins get every column except the credential.
      expect(r.setupSql).toContain('GRANT SELECT ("address_id", "national_id", "picture", "store_id") ON "public"."staff" TO mcp_admin;');
      expect(r.policyYaml).toContain("Credentials (staff.password) are granted to no database role");
    } finally {
      catalogRows.splice(catalogRows.length - extra.length, extra.length);
    }
  });

  it("warns in the setup script when every login may create objects in a schema", async () => {
    const r = await runInit(fakeInitDb({}, ["public"]) as any, opts);
    expect(r.publicCreateSchemas).toEqual(["public"]);
    expect(r.setupSql).toContain('-- REVOKE CREATE ON SCHEMA "public" FROM PUBLIC;');
  });

  it("writes a setup script that grants analysts only non-personal columns and never writes", async () => {
    const { setupSql } = await runInit(fakeInitDb() as any, opts);
    expect(setupSql).toContain('GRANT SELECT ("id", "company_name", "tenant_id") ON "public"."customers" TO mcp_analyst;');
    expect(setupSql).toContain('GRANT SELECT ON "public"."customers" TO mcp_admin;');
    expect(setupSql).toContain("NOINHERIT");
    expect(setupSql).toContain("default_transaction_read_only = on");
    expect(setupSql).not.toMatch(/GRANT (INSERT|UPDATE|DELETE|TRUNCATE|ALL)/i);
  });

  it("single-login mode: no per-role database roles, one read-only login", async () => {
    const r = await runInit(fakeInitDb() as any, { ...opts, mode: "single_login" });
    const doc = parse(r.policyYaml);
    expect(doc.engine.role_switching).toBe(false);
    expect(doc.roles.analyst.pg_role).toBeUndefined();
    expect(PolicyFileSchema.safeParse(doc).success).toBe(true);
    expect(r.setupSql).toContain("CREATE ROLE mcp_readonly LOGIN");
    expect(r.setupSql).not.toContain("mcp_analyst");
  });

  it("only with --sample-pii, flags columns whose values look like emails or cards", async () => {
    const emails = Array.from({ length: 10 }, (_, i) => `person${i}@example.com`);
    const cards = Array.from({ length: 10 }, () => "4111 1111 1111 1111");
    const db = fakeInitDb({ notes: cards, company_name: emails.map((e) => e.split("@")[0]) });
    const r = await runInit(db as any, { ...opts, samplePii: true });
    const flagged = r.tables.flatMap((t) => t.columns.filter((c) => c.pii).map((c) => `${t.name}.${c.name}:${c.pii!.reason}`));
    expect(flagged).toContain("orders.notes:values look like card numbers");
    expect(flagged.some((f) => f.startsWith("customers.company_name"))).toBe(false);
  });
});

describe("B2 single-login mode", () => {
  const doc = (roleSwitching: boolean) => ({
    version: 1,
    engine: { type: "postgres", role_switching: roleSwitching },
    roles: { analyst: { tables: ["orders"] }, auditor: { tables: ["orders"] } },
  });

  it("custom roles need pg_role only when role switching is on", () => {
    expect(PolicyFileSchema.safeParse(doc(true)).success).toBe(false);
    expect(PolicyFileSchema.safeParse(doc(false)).success).toBe(true);
  });

  it("opens a read-only transaction without SET LOCAL ROLE", () => {
    const engine = new PostgresQueryEngine({
      connectionString: "postgres://u:p@127.0.0.1:1/db",
      policy: resolvePolicyObject(doc(false), process.cwd()),
    });
    const sql = engine.buildSessionInitSql("analyst");
    expect(sql[0]).toMatch(/^BEGIN READ ONLY/);
    expect(sql.join(";")).not.toContain("SET LOCAL ROLE");
    const switching = new PostgresQueryEngine({
      connectionString: "postgres://u:p@127.0.0.1:1/db",
      policy: resolvePolicyObject({ ...doc(true), roles: { analyst: { tables: ["orders"] } } }, process.cwd()),
    });
    expect(switching.buildSessionInitSql("analyst").join(";")).toContain("SET LOCAL ROLE mcp_analyst");
    void engine.close();
    void switching.close();
  });
});
