/**
 * Live PostgreSQL integration test for Phase 0 P0-3 (masked views) and P0-1 (PostgresAuditSink).
 */
import pg from "pg";
import { randomUUID } from "node:crypto";
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { PostgresQueryEngine } from "../../src/database/postgres-adapter.js";
import { PostgresAuditSink } from "../../src/database/audit-sinks.js";
import { AuditLogger } from "../../src/database/audit.js";
import { resolvePolicyObject } from "../../src/policy/loader.js";

describe("Live PostgreSQL Phase 0: masked views and audit sink", () => {
  let engine: PostgresQueryEngine;

  beforeAll(async () => {
    const policy = resolvePolicyObject(
      {
        version: 1,
        engine: { type: "postgres", connection_string_env: "PG_TEST_URL", statement_timeout_ms: 3000 },
        roles: {
          public_viewer: { tables: [] },
          analyst: {
            tables: ["customers", "api_usage"],
            pg_role: "mcp_analyst_masked",
            pii_mode: "transform",
          },
          admin: { tables: ["customers", "api_usage"], pg_role: "mcp_full", allow_pii: true },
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

  it("reads masked PII through mcp_masked_mcp_analyst_masked view without raw table SELECT", async () => {
    const res = await engine.executeQuery(
      "SELECT id, billing_email, stripe_customer_id FROM customers ORDER BY id",
      "analyst",
      "masked-analyst"
    );
    expect(res.rowCount).toBeGreaterThan(0);
    expect(res.rows[0].billing_email).toMatch(/^.\*\*\*@/);
    expect(res.rows[0].stripe_customer_id).toMatch(/^\*\*\*+\w{4}$/);

    // Direct SELECT on public.customers as mcp_analyst_masked must be denied by PostgreSQL
    const client = await engine.getPool().connect();
    try {
      await client.query("BEGIN READ ONLY");
      await client.query("SET LOCAL ROLE mcp_analyst_masked");
      await expect(client.query("SELECT billing_email FROM public.customers LIMIT 1")).rejects.toThrow(
        /permission denied/i
      );
    } finally {
      await client.query("ROLLBACK").catch(() => {});
      client.release();
    }
  });

  it("writes and queries tamper-evident audit entries in PostgresAuditSink", async () => {
    const url = new URL(process.env.PG_TEST_URL!);
    url.username = "mcp_audit_writer";
    url.password = "audit_fixture_only";
    const writer = new pg.Pool({ connectionString: url.toString() });
    const replicaId = randomUUID();
    const audit = new AuditLogger({ enablePersistence: false });
    const sink = new PostgresAuditSink({ pool: writer, replicaId, requireReceipts: true });
    audit.registerDriver(sink);
    try {
      await audit.initDrivers();
      const entry = await audit.confirmRelease({
        principal: "live-audit@corp.test", role: "analyst", query: "SELECT 1",
        executionTimeMs: 0.75,
      });
      await audit.flushDrivers();
      const { rows } = await writer.query(
        "SELECT id, replica_id, entry_hash FROM mcp_audit.audit_log WHERE id = $1", [entry.id]
      );
      expect(rows).toEqual([{ id: entry.id, replica_id: replicaId, entry_hash: entry.entryHash }]);
      const restarted = new PostgresAuditSink({ pool: writer, replicaId, requireReceipts: true });
      await restarted.confirm(entry);
      await expect(restarted.confirm({ ...entry, entryHash: "different" })).rejects.toThrow(/mismatched/);
      await restarted.close();
      const { rows: [rights] } = await writer.query(`
        SELECT has_table_privilege(current_user, 'mcp_audit.audit_log', 'UPDATE,DELETE') AS mutate,
               has_schema_privilege(current_user, 'mcp_audit', 'CREATE') AS ddl,
               has_column_privilege(current_user, 'mcp_audit.audit_log', 'payload', 'SELECT') AS read_payload
      `);
      expect(rights).toEqual({ mutate: false, ddl: false, read_payload: false });
      const { rows: [gateway] } = await engine.getPool().query("SHOW transaction_read_only");
      expect(gateway.transaction_read_only).toBe("on");
    } finally {
      await audit.closeDrivers();
      await writer.end();
    }
  });
});
