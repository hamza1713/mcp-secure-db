import { describe, it, expect, beforeAll, afterAll } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import { createSecureMcpServer } from "../src/server.js";
import { classifyTableMetadataWithPolicy, resolvePolicyObject } from "../src/policy/loader.js";
import { PostgresAstValidator } from "../src/security/pg-ast-validator.js";
import { applyPiiTransforms, resolveTransformedColumns } from "../src/security/pii-transform.js";
import { enforceResultPolicy } from "../src/security/result-policy.js";
import { AuditLogger } from "../src/database/audit.js";
import { MemoryApprovalStore } from "../src/security/approvals.js";
import { PostgresQueryEngine } from "../src/database/postgres-adapter.js";
import type { QueryEngine } from "../src/database/query-engine.js";

const SCRATCH_DIR = path.resolve(process.cwd(), "tests", "scratch");
const DB_FILE = "remediation-custom-roles.db";
const DB_PATH = path.join(SCRATCH_DIR, DB_FILE);

describe("Senior Engineering Audit Remediation Fixes", () => {
  beforeAll(() => {
    fs.mkdirSync(SCRATCH_DIR, { recursive: true });
    if (fs.existsSync(DB_PATH)) fs.unlinkSync(DB_PATH);
    const db = new DatabaseSync(DB_PATH);
    db.exec(`
      CREATE TABLE public_items (id INTEGER PRIMARY KEY, label TEXT NOT NULL);
      INSERT INTO public_items VALUES (1, 'Alpha'), (2, 'Beta');
      CREATE TABLE clinic_records (id INTEGER PRIMARY KEY, patient_code TEXT NOT NULL, diagnosis TEXT NOT NULL, salary_usd INTEGER NOT NULL);
      INSERT INTO clinic_records VALUES (1, 'P-100', 'Hypertension', 185000), (2, 'P-101', 'Asthma', 142000);
    `);
    db.close();
  });

  afterAll(() => {
    try {
      fs.unlinkSync(DB_PATH);
    } catch {
      // ignore cleanup lock
    }
  });

  describe("1. Duplicate-column PII masking alignment & custom policy result checks", () => {
    it("masks the exact disambiguated column by position instead of masking the wrong column", async () => {
      const policy = resolvePolicyObject(
        {
          version: 1,
          engine: { type: "sqlite", sqlite_path: `./${DB_FILE}` },
          roles: {
            public_viewer: { tables: ["public_items"] },
            analyst: { tables: ["clinic_records"], pii_mode: "transform" },
            admin: { tables: ["public_items", "clinic_records"], allow_pii: true },
          },
          pii: {
            columns: { clinic_records: ["diagnosis", "salary_usd"] },
            transforms: {
              "clinic_records.diagnosis": "redact",
              "clinic_records.salary_usd": "redact",
            },
          },
        },
        SCRATCH_DIR
      );
      const audit = new AuditLogger({ enablePersistence: false });
      const instance = createSecureMcpServer({ policy, audit, oauth: null, stdioRole: "analyst" });
      try {
        // Selecting `id` then `salary_usd AS id`: disambiguator produces ["id", "id_2"].
        // Without positional tracking, `id` (1) was masked while `id_2` (185000) leaked raw!
        const res = await instance.handleExecuteAnalyticalSql({
          query: "SELECT id, salary_usd AS id FROM clinic_records LIMIT 5",
        });
        expect(res.isError).toBeUndefined();
        const body = JSON.parse(res.content[0].text);
        expect(body.columns).toEqual(["id", "id_2"]);
        expect(body.rows.map((r: any) => r.id).sort((a: number, b: number) => a - b)).toEqual([1, 2]);
        expect(body.rows[0].id_2).toBe("[REDACTED]");
        expect(body.rows[1].id_2).toBe("[REDACTED]");

        // Duplicate same PII column: both copies must be masked
        const dupRes = await instance.handleExecuteAnalyticalSql({
          query: "SELECT salary_usd, salary_usd FROM clinic_records LIMIT 5",
        });
        expect(dupRes.isError).toBeUndefined();
        const dupBody = JSON.parse(dupRes.content[0].text);
        expect(dupBody.columns).toEqual(["salary_usd", "salary_usd_2"]);
        expect(dupBody.rows[0].salary_usd).toBe("[REDACTED]");
        expect(dupBody.rows[0].salary_usd_2).toBe("[REDACTED]");
      } finally {
        await instance.engine.close();
        await instance.closeResources();
      }
    });

    it("resolves positional transformedOutputs in PostgresAstValidator and applyPiiTransforms", () => {
      const pgValidator = new PostgresAstValidator({
        roleAllowedTables: {
          unauthenticated: [],
          public_viewer: ["clinic_records"],
          analyst: ["clinic_records"],
          admin: ["clinic_records"],
        },
        tableMetadata: {
          clinic_records: {
            name: "clinic_records",
            description: "Clinic",
            adminOnly: false,
            rowCount: 2,
            columns: [
              { name: "id", type: "int4", isPII: false, description: "" },
              { name: "salary_usd", type: "int4", isPII: true, description: "" },
            ],
          },
        },
        piiColumns: new Set(["salary_usd"]),
        piiColumnsByTable: { clinic_records: new Set(["salary_usd"]) },
        piiTransformRoles: ["analyst"],
        piiTransforms: { clinic_records: { salary_usd: "redact" } },
      });

      const v = pgValidator.validate("SELECT id, salary_usd AS id FROM clinic_records", "analyst");
      expect(v.valid).toBe(true);
      expect(v.transformedPositions).toEqual([2]);

      const cols = ["id", "id_2"];
      const rows: Record<string, unknown>[] = [{ id: 42, id_2: 185000 }];
      const transformsWithPos = (v.transformedOutputs ?? []).map((o, i) => ({
        ...o,
        position: v.transformedPositions?.[i],
      }));
      const resolved = applyPiiTransforms(cols, rows, transformsWithPos);
      expect(resolved).toEqual(["id_2"]);
      expect(rows[0]).toEqual({ id: 42, id_2: "[REDACTED]" });
      expect(resolveTransformedColumns(cols, transformsWithPos)).toEqual(["id_2"]);
    });

    it("enforces policy-declared custom PII columns and auto-tag patterns in Layer 5 result policy", () => {
      expect(() =>
        enforceResultPolicy({
          role: "analyst",
          allowPii: false,
          columns: ["diagnosis"],
          rows: [{ diagnosis: "Asthma" }],
          piiColumns: new Set(["diagnosis"]),
        })
      ).toThrow(/ResultPolicyViolation.*diagnosis/);

      expect(() =>
        enforceResultPolicy({
          role: "analyst",
          allowPii: false,
          columns: ["patient_ssn_raw"],
          rows: [{ patient_ssn_raw: "not-matching-regex" }],
          piiAutoTagPatterns: [/(?:^|_)ssn(?:$|_)/i],
        })
      ).toThrow(/ResultPolicyViolation.*patient_ssn_raw/);
    });
  });

  describe("2. Custom role tables included in schema introspection", () => {
    it("introspects and authorizes tables granted exclusively to custom roles", async () => {
      const policy = resolvePolicyObject(
        {
          version: 1,
          engine: { type: "sqlite", sqlite_path: `./${DB_FILE}` },
          adhoc_sql: { enabled: true, allowed_roles: ["clinic_staff", "admin"] },
          roles: {
            public_viewer: { tables: ["public_items"] },
            analyst: { tables: ["public_items"] },
            // Note: clinic_records is NOT in public_viewer, analyst, or admin!
            admin: { tables: ["public_items"], allow_pii: true },
            clinic_staff: { tables: ["clinic_records"], allow_pii: false },
          },
          pii: { columns: { clinic_records: ["diagnosis", "salary_usd"] } },
        },
        SCRATCH_DIR
      );

      const classified = classifyTableMetadataWithPolicy(
        [
          { name: "public_items", rowCount: 2, columns: [{ name: "id", type: "INTEGER" }, { name: "label", type: "TEXT" }] },
          { name: "clinic_records", rowCount: 2, columns: [{ name: "id", type: "INTEGER" }, { name: "patient_code", type: "TEXT" }, { name: "diagnosis", type: "TEXT" }, { name: "salary_usd", type: "INTEGER" }] },
        ],
        policy
      );
      expect(Object.keys(classified.tableMetadata).sort()).toEqual(["clinic_records", "public_items"]);

      const audit = new AuditLogger({ enablePersistence: false });
      const instance = createSecureMcpServer({ policy, audit, oauth: null, stdioRole: "clinic_staff" });
      try {
        const listRes = await instance.handleListTables({});
        const listBody = JSON.parse(listRes.content[0].text);
        expect(listBody.tables.map((t: any) => t.name)).toEqual(["clinic_records"]);

        const sqlRes = await instance.handleExecuteAnalyticalSql({
          query: "SELECT id, patient_code FROM clinic_records ORDER BY id LIMIT 5",
        });
        expect(sqlRes.isError).toBeUndefined();
        const sqlBody = JSON.parse(sqlRes.content[0].text);
        expect(sqlBody.rows).toEqual([
          { id: 1, patient_code: "P-100" },
          { id: 2, patient_code: "P-101" },
        ]);
      } finally {
        await instance.engine.close();
        await instance.closeResources();
      }
    });
  });

  describe("3. PostgresAstValidator blocks (table).* indirection and whole-row references", () => {
    const validator = new PostgresAstValidator({
      roleAllowedTables: {
        unauthenticated: [],
        public_viewer: ["customers"],
        analyst: ["customers"],
        admin: ["customers"],
      },
      tableMetadata: {
        customers: {
          name: "customers",
          description: "Customers",
          adminOnly: false,
          rowCount: 10,
          columns: [
            { name: "id", type: "int4", isPII: false, description: "" },
            { name: "name", type: "text", isPII: false, description: "" },
            { name: "billing_email", type: "text", isPII: true, description: "" },
          ],
        },
      },
      piiColumns: new Set(["billing_email"]),
      piiColumnsByTable: { customers: new Set(["billing_email"]) },
      piiAccessRoles: ["admin"],
    });

    it.each([
      "SELECT (customers).* FROM customers",
      "SELECT (c).* FROM customers c",
      "SELECT ROW((c).*) FROM customers c",
      "SELECT customers FROM customers",
      "SELECT c FROM customers c",
      "SELECT c::text FROM customers c",
    ])("rejects '%s' for analyst", (sql) => {
      const res = validator.validate(sql, "analyst");
      expect(res.valid).toBe(false);
    });

    it("still allows (customers).* and whole-row references for admin with allow_pii", () => {
      expect(validator.validate("SELECT (customers).* FROM customers", "admin").valid).toBe(true);
      expect(validator.validate("SELECT c FROM customers c", "admin").valid).toBe(true);
    });
  });

  describe("4. Engine initialization runs once and rate limiting runs before approvalGate", () => {
    it("calls engine.init() at most once across list_tables, describe_table, verify_query_safety, and catalog", async () => {
      const policy = resolvePolicyObject(
        {
          version: 1,
          roles: {
            analyst: { tables: ["customers"] },
          },
        },
        process.cwd()
      );
      let initCalls = 0;
      const stubEngine: QueryEngine = {
        async init() {
          initCalls += 1;
        },
        async healthCheck() {
          return true;
        },
        getActivePolicy() {
          return policy;
        },
        validate(sql) {
          return { valid: true, sanitizedQuery: sql, tablesAccessed: ["customers"], columnsAccessed: ["id"], limitInjected: 100 };
        },
        async executeQuery() {
          throw new Error("not used");
        },
        async executeParameterizedQuery() {
          throw new Error("not used");
        },
        getTables() {
          return [{ name: "customers", description: "", rowCount: 1, columns: ["id"] }];
        },
        getTableSchema() {
          return {
            name: "customers",
            description: "",
            rowCount: 1,
            columns: [{ name: "id", type: "INT", isPII: false, description: "", hidden: false }],
            redactedPiiColumnCount: 0,
          };
        },
        getFilteredCatalog() {
          return {};
        },
        async close() {},
      };

      const instance = createSecureMcpServer({
        policy,
        engine: stubEngine,
        oauth: null,
        stdioRole: "analyst",
        audit: new AuditLogger({ enablePersistence: false }),
      });

      await instance.handleListTables({});
      await instance.handleListTables({});
      await instance.handleDescribeTable({ table_name: "customers" });
      await instance.handleVerifyQuerySafety({ query: "SELECT id FROM customers" });
      await instance.handleVerifyQuerySafety({ query: "SELECT id FROM customers" });
      await instance.handleReadCatalogResource(new URL("schema://catalog"));

      expect(initCalls).toBe(1);
      await instance.closeResources();
    });

    it("enforces rate limits before creating pending approvals", async () => {
      const policy = resolvePolicyObject(
        {
          version: 1,
          roles: {
            analyst: {
              tables: ["customers"],
              rate_limit: { max_queries_per_minute: 1, max_rows_per_hour: 1000 },
            },
          },
          approvals: {
            rules: [{ name: "hold_all", level: "confirm", when: { tables: ["customers"] } }],
          },
        },
        process.cwd()
      );
      const approvalStore = new MemoryApprovalStore();
      const audit = new AuditLogger({ enablePersistence: false });
      const instance = createSecureMcpServer({
        policy,
        approvalStore,
        audit,
        oauth: null,
        stdioRole: "analyst",
      });
      try {
        const first = await instance.handleExecuteAnalyticalSql({
          query: "SELECT id FROM customers LIMIT 5",
        });
        expect(first.isError).toBe(true);
        expect(first.content[0].text).toContain("ApprovalRequired");

        // Second call within the minute must hit RateLimitExceeded, NOT create a second approval record
        const second = await instance.handleExecuteAnalyticalSql({
          query: "SELECT id FROM customers LIMIT 5",
        });
        expect(second.isError).toBe(true);
        expect(second.content[0].text).toContain("RateLimitExceeded");
        expect((await approvalStore.listPending(Date.now(), 100)).length).toBe(1);
      } finally {
        await instance.engine.close();
        await instance.closeResources();
      }
    });
  });

  describe("5. CLI does not crash on module-level defaultInstance when OAuth maps custom roles", () => {
    it("runs dist/cli.js --validate-policy even when MCP_SECURE_DB_OAUTH_ROLE_MAP names a custom role", () => {
      const cliPath = path.resolve(process.cwd(), "dist", "cli.js");
      const customPolicyPath = path.resolve(
        process.cwd(),
        "examples",
        "policies",
        "custom-roles.policy.yaml"
      );
      const res = spawnSync(process.execPath, [cliPath, "--validate-policy", "--config", customPolicyPath], {
        encoding: "utf8",
        env: {
          ...process.env,
          MCP_SECURE_DB_OAUTH_ISSUER: "https://idp.example.com",
          MCP_SECURE_DB_OAUTH_JWKS_URL: "https://idp.example.com/.well-known/jwks.json",
          MCP_SECURE_DB_OAUTH_AUTHORIZATION_ENDPOINT: "https://idp.example.com/authorize",
          MCP_SECURE_DB_OAUTH_TOKEN_ENDPOINT: "https://idp.example.com/token",
          MCP_SECURE_DB_OAUTH_ROLE_MAP: JSON.stringify({ finance: "billing_analyst" }),
        },
      });
      expect(res.status).toBe(0);
      expect(JSON.parse(res.stdout).valid).toBe(true);
    });
  });

  describe("6. PostgresQueryEngine releases broken client with error when ROLLBACK fails", () => {
    it("passes the rollback error to client.release(err) so poisoned connections are discarded", async () => {
      const engine = new PostgresQueryEngine({
        connectionString: "postgres://user:pass@127.0.0.1:5432/db",
        audit: new AuditLogger({ enablePersistence: false }),
      });
      const releaseCalls: unknown[] = [];
      const fakeClient = {
        query: async (arg: any) => {
          const text = typeof arg === "string" ? arg : arg?.text;
          if (text === "ROLLBACK") throw new Error("connection terminated unexpectedly");
          if (text?.startsWith("SELECT 1")) return { fields: [{ name: "x" }], rows: [[1]] };
          return { fields: [], rows: [] };
        },
        release: (err?: unknown) => {
          releaseCalls.push(err);
        },
      };
      (engine as any).pool = {
        connect: async () => fakeClient,
        end: async () => {},
      };

      const result = await engine.executeValidatedSql("SELECT 1 AS x", "analyst", "p1");
      expect(result.rows).toEqual([{ x: 1 }]);
      expect(releaseCalls.length).toBe(1);
      expect(releaseCalls[0]).toBeInstanceOf(Error);
      expect((releaseCalls[0] as Error).message).toMatch(/connection terminated/);
    });
  });
});
