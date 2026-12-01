/**
 * Phase 1 / M0 regression suite for security bugs found in the production
 * readiness review:
 *   1. `allow_pii` must drive PII access (not the literal role name "admin").
 *   2. A view granted to one role must not be readable by other roles.
 *   3. `require_tenant_id` must not be silently bypassed by admin; bypass is an
 *      explicit per-role `bypass_tenant_requirement` opt-in.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { resolvePolicyObject } from "../src/policy/loader.js";
import { SecureDatabaseEngine } from "../src/database/engine.js";
import { SQLValidator } from "../src/security/validator.js";
import { PostgresAstValidator } from "../src/security/pg-ast-validator.js";
import { enforceResultPolicy } from "../src/security/result-policy.js";
import type { TableMetadata } from "../src/types.js";
import { AuditLogger, listAuditSegments, verifyAuditLogChain } from "../src/database/audit.js";

const SCRATCH_DIR = path.resolve(process.cwd(), "tests", "scratch");
const DB_FILE = "m0-security-fixes.db";
const DB_PATH = path.join(SCRATCH_DIR, DB_FILE);

const TABLE_METADATA: Record<string, TableMetadata> = {
  customers: {
    name: "customers",
    description: "customers",
    adminOnly: false,
    rowCount: 2,
    columns: [
      { name: "id", type: "INTEGER", description: "id", isPII: false },
      { name: "name", type: "TEXT", description: "name", isPII: false },
      { name: "contact_email", type: "TEXT", description: "email", isPII: true },
    ],
  },
  vault: {
    name: "vault",
    description: "vault",
    adminOnly: true,
    rowCount: 1,
    columns: [
      { name: "id", type: "INTEGER", description: "id", isPII: false },
      { name: "note", type: "TEXT", description: "note", isPII: false },
    ],
  },
} as any;

const ROLE_TABLES = {
  unauthenticated: [],
  public_viewer: ["customers"],
  analyst: ["customers"],
  admin: ["customers", "vault", "vault_summary"],
} as const;

function basePolicy(overrides: Record<string, unknown> = {}) {
  return {
    version: 1,
    engine: { type: "sqlite", sqlite_path: `./${DB_FILE}`, statement_timeout_ms: 3000 },
    adhoc_sql: { enabled: true, allowed_roles: ["analyst", "admin"] },
    roles: {
      public_viewer: { tables: ["customers"] },
      // analyst explicitly opted IN to PII
      analyst: { tables: ["customers"], allow_pii: true },
      // admin explicitly opted OUT of PII; view granted to admin only
      admin: { tables: ["customers", "vault"], views: ["vault_summary"], allow_pii: false },
    },
    pii: { columns: { customers: ["contact_email"] } },
    ...overrides,
  };
}

describe("Phase 1 / M0 security regressions", () => {
  beforeAll(() => {
    fs.mkdirSync(SCRATCH_DIR, { recursive: true });
    if (fs.existsSync(DB_PATH)) fs.unlinkSync(DB_PATH);
    const db = new DatabaseSync(DB_PATH);
    db.exec(`
      CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT NOT NULL, contact_email TEXT NOT NULL);
      INSERT INTO customers VALUES (1, 'Acme', 'ops@acme.example.com'), (2, 'Globex', 'it@globex.example.com');
      CREATE TABLE vault (id INTEGER PRIMARY KEY, note TEXT NOT NULL);
      INSERT INTO vault VALUES (1, 'board-only figures');
      CREATE VIEW vault_summary AS SELECT id, note FROM vault;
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

  describe("1. allow_pii drives PII access", () => {
    it("SQLite validator honours piiAccessRoles instead of the admin role name", () => {
      const v = new SQLValidator({
        dialect: "sqlite",
        roleAllowedTables: ROLE_TABLES as any,
        tableMetadata: TABLE_METADATA,
        piiColumnsByTable: { customers: new Set(["contact_email"]) },
        piiAccessRoles: ["analyst"],
      });
      expect(v.validate("SELECT id, contact_email FROM customers", "analyst").valid).toBe(true);
      const admin = v.validate("SELECT id, contact_email FROM customers", "admin");
      expect(admin.valid).toBe(false);
      expect(admin.violationReason).toMatch(/PII/i);
    });

    it("PostgreSQL validator honours piiAccessRoles instead of the admin role name", () => {
      const v = new PostgresAstValidator({
        roleAllowedTables: ROLE_TABLES as any,
        tableMetadata: TABLE_METADATA,
        piiColumnsByTable: { customers: new Set(["contact_email"]) },
        piiAccessRoles: ["analyst"],
      });
      expect(v.validate("SELECT id, contact_email FROM customers", "analyst").valid).toBe(true);
      const admin = v.validate("SELECT id, contact_email FROM customers", "admin");
      expect(admin.valid).toBe(false);
      expect(admin.violationReason).toMatch(/PII/i);
    });

    it("result policy uses the explicit allowPii flag", () => {
      const rows = [{ id: 1, contact_email: "ops@acme.example.com" }];
      expect(() =>
        enforceResultPolicy({ role: "admin", allowPii: false, columns: ["id", "contact_email"], rows })
      ).toThrow(/ResultPolicyViolation/);
      expect(() =>
        enforceResultPolicy({ role: "analyst", allowPii: true, columns: ["id", "contact_email"], rows })
      ).not.toThrow();
    });

    it("engine enforces allow_pii end-to-end (validator, authorizer and catalog)", async () => {
      const policy = resolvePolicyObject(basePolicy(), SCRATCH_DIR);
      const engine = new SecureDatabaseEngine({ policy, timeoutMs: 3000 });
      try {
        await engine.init();
        // admin opted out of PII
        await expect(
          engine.executeQuery("SELECT id, contact_email FROM customers", "admin", "m0-admin")
        ).rejects.toThrow(/PII|denied/i);
        const adminCols = engine.getTables("admin").find((t) => t.name === "customers")?.columns;
        expect(adminCols).not.toContain("contact_email");

        // analyst opted in to PII
        const res = await engine.executeQuery(
          "SELECT id, contact_email FROM customers ORDER BY id",
          "analyst",
          "m0-analyst"
        );
        expect(res.rows[0].contact_email).toBe("ops@acme.example.com");
        const analystCols = engine.getTables("analyst").find((t) => t.name === "customers")?.columns;
        expect(analystCols).toContain("contact_email");
      } finally {
        await engine.close();
      }
    });
  });

  describe("2. Views are scoped to the roles that list them", () => {
    const viewOpts = {
      roleAllowedTables: ROLE_TABLES as any,
      tableMetadata: TABLE_METADATA,
      extraAllowedViews: ["vault_summary"],
    };

    it("SQLite validator rejects another role's view", () => {
      const v = new SQLValidator({ dialect: "sqlite", ...viewOpts });
      expect(v.validate("SELECT id FROM vault_summary", "analyst").valid).toBe(false);
      expect(v.validate("SELECT id FROM vault_summary", "public_viewer").valid).toBe(false);
      expect(v.validate("SELECT id FROM vault_summary", "admin").valid).toBe(true);
    });

    it("PostgreSQL validator rejects another role's view", () => {
      const v = new PostgresAstValidator(viewOpts);
      expect(v.validate("SELECT id FROM vault_summary", "analyst").valid).toBe(false);
      expect(v.validate("SELECT id FROM vault_summary", "public_viewer").valid).toBe(false);
      expect(v.validate("SELECT id FROM vault_summary", "admin").valid).toBe(true);
    });

    it("engine rejects an admin-only view for analyst and serves it to admin", async () => {
      const policy = resolvePolicyObject(basePolicy(), SCRATCH_DIR);
      const engine = new SecureDatabaseEngine({ policy, timeoutMs: 3000 });
      try {
        await engine.init();
        await expect(
          engine.executeQuery("SELECT id FROM vault_summary", "analyst", "m0-analyst")
        ).rejects.toThrow(/denied|not permitted|authorized/i);
        const ok = await engine.executeQuery("SELECT id, note FROM vault_summary", "admin", "m0-admin");
        expect(ok.rowCount).toBe(1);
      } finally {
        await engine.close();
      }
    });
  });

  describe("3. require_tenant_id has no implicit admin bypass", () => {
    it("admin without a tenant is denied unless bypass_tenant_requirement is set", async () => {
      const strict = resolvePolicyObject(
        basePolicy({ tenant_isolation: { enabled: true, require_tenant_id: true } }),
        SCRATCH_DIR
      );
      const strictEngine = new SecureDatabaseEngine({ policy: strict, timeoutMs: 3000 });
      try {
        await strictEngine.init();
        await expect(
          strictEngine.executeQuery("SELECT id FROM customers", "admin", "m0-admin")
        ).rejects.toThrow(/tenant/i);
        const scoped = await strictEngine.executeQuery("SELECT id FROM customers", "admin", "m0-admin", {
          tenantId: "tenant_acme",
        });
        expect(scoped.rowCount).toBe(2);
      } finally {
        await strictEngine.close();
      }

      const doc = basePolicy({ tenant_isolation: { enabled: true, require_tenant_id: true } }) as any;
      doc.roles.admin.bypass_tenant_requirement = true;
      const bypass = resolvePolicyObject(doc, SCRATCH_DIR);
      expect(bypass.roles.admin.bypassTenantRequirement).toBe(true);
      expect(bypass.roles.analyst.bypassTenantRequirement).toBe(false);
      const bypassEngine = new SecureDatabaseEngine({ policy: bypass, timeoutMs: 3000 });
      try {
        await bypassEngine.init();
        const res = await bypassEngine.executeQuery("SELECT id FROM customers", "admin", "m0-admin");
        expect(res.rowCount).toBe(2);
        await expect(
          bypassEngine.executeQuery("SELECT id FROM customers", "analyst", "m0-analyst")
        ).rejects.toThrow(/tenant/i);
      } finally {
        await bypassEngine.close();
      }
    });
  });
});

describe("4. Audit rotation keeps verifiable history", () => {
  const dir = path.join(SCRATCH_DIR, "m0-audit-rotation");
  const logPath = path.join(dir, "audit.jsonl");

  beforeAll(() => {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.mkdirSync(dir, { recursive: true });
  });
  afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));

  function writeEntries(logger: InstanceType<typeof AuditLogger>, n: number) {
    for (let i = 0; i < n; i++) {
      logger.log({
        principal: "rotation-test",
        role: "analyst",
        tool: "execute_analytical_sql",
        query: `SELECT ${i} AS n -- padding padding padding padding padding`,
        status: "SUCCESS",
      });
    }
  }

  it("rotates into multiple retained segments and verifies the full chain", () => {
    const logger = new AuditLogger({ logFilePath: logPath, maxFileBytes: 2048, maxRotatedFiles: 50, hmacKey: "" });
    writeEntries(logger, 60);

    const segments = listAuditSegments(logPath);
    expect(segments.length).toBeGreaterThan(2);
    // No history is deleted while under the retention limit
    const total = segments.reduce(
      (n, s) => n + fs.readFileSync(s, "utf8").trim().split("\n").length,
      0
    );
    const anchors = segments.length - 1;
    expect(total).toBe(60 + anchors);

    const report = verifyAuditLogChain(logPath, { hmacKey: "" });
    expect(report.valid).toBe(true);
    expect(report.segments.length).toBe(segments.length);
    expect(report.firstSeq).toBe(1);
    expect(report.lastSeq).toBe(60 + anchors);

    // Rotation anchors are attributed to the system, not to a user role
    const second = fs.readFileSync(segments[1], "utf8").split("\n")[0];
    expect(JSON.parse(second)).toMatchObject({ status: "ROTATION_ANCHOR", role: "system" });
  });

  it("detects a deleted middle segment", () => {
    const segments = listAuditSegments(logPath);
    const middle = segments[1];
    const backup = fs.readFileSync(middle);
    fs.unlinkSync(middle);
    try {
      const report = verifyAuditLogChain(logPath, { hmacKey: "" });
      expect(report.valid).toBe(false);
      expect(report.error).toMatch(/seq|prevHash|chain/i);
    } finally {
      fs.writeFileSync(middle, backup);
    }
  });

  it("prunes only the oldest segments beyond maxRotatedFiles and still verifies", () => {
    const pruneDir = path.join(dir, "prune");
    fs.mkdirSync(pruneDir, { recursive: true });
    const prunePath = path.join(pruneDir, "audit.jsonl");
    const logger = new AuditLogger({ logFilePath: prunePath, maxFileBytes: 2048, maxRotatedFiles: 2, hmacKey: "" });
    writeEntries(logger, 80);

    const segments = listAuditSegments(prunePath);
    // 2 rotated segments + the active file
    expect(segments.length).toBe(3);
    const report = verifyAuditLogChain(prunePath, { hmacKey: "" });
    expect(report.valid).toBe(true);
    expect(report.firstSeq).toBeGreaterThan(1);
  });
});

describe("5. Request paths use injected audit and metrics instances", () => {
  it("no module outside the defining ones calls the process-wide singletons directly", () => {
    const srcDir = path.resolve(process.cwd(), "src");
    const allowed = new Set([
      path.join(srcDir, "database", "audit.ts"),
      path.join(srcDir, "observability", "metrics.ts"),
    ]);
    const offenders: string[] = [];
    const walk = (dir: string) => {
      for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, ent.name);
        if (ent.isDirectory()) walk(full);
        else if (full.endsWith(".ts") && !allowed.has(full)) {
          fs.readFileSync(full, "utf8")
            .split(/\r?\n/)
            .forEach((line, i) => {
              if (/\bauditLogger\.|\bmetricsRegistry\./.test(line)) {
                offenders.push(`${path.relative(srcDir, full)}:${i + 1}`);
              }
            });
        }
      }
    };
    walk(srcDir);
    expect(offenders).toEqual([]);
  });
});
