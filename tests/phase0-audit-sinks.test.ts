/**
 * Phase 0 / P0-1: Durable centralized multi-replica audit sinks (PostgreSQL + Webhook).
 */
import crypto from "node:crypto";
import http from "node:http";
import { describe, it, expect, afterEach } from "vitest";
import { AuditLogger } from "../src/database/audit.js";
import { PostgresAuditSink, WebhookAuditSink } from "../src/database/audit-sinks.js";
import { MetricsRegistry } from "../src/observability/metrics.js";

describe("Phase 0 P0-1: durable centralized audit sinks", () => {
  const servers: http.Server[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      const s = servers.pop()!;
      await new Promise<void>((resolve) => s.close(() => resolve()));
    }
  });

  it("PostgresAuditSink verifies writer privileges without DDL, batches entries via UNNEST, and flushes cleanly", async () => {
    const queries: Array<{ sql: string; params?: unknown[] }> = [];
    const mockPool = {
      query: async (sql: string, params?: unknown[]) => {
        queries.push({ sql, params });
        return { rows: [{ writable: true }] };
      },
    } as any;

    const metrics = new MetricsRegistry();
    const audit = new AuditLogger({ enablePersistence: false, failClosed: true });
    const pgSink = new PostgresAuditSink({
      pool: mockPool,
      schema: "mcp_audit",
      table: "audit_log",
      replicaId: "pod-a-1",
      batchSize: 10,
      flushIntervalMs: 5000,
      metrics,
    });
    audit.registerDriver(pgSink);
    await audit.initDrivers();

    expect(queries[0].sql).toContain("has_table_privilege");
    expect(queries.some((q) => q.sql.includes("CREATE"))).toBe(false);

    audit.assertWritable();
    audit.log({
      principal: "alice@corp.test",
      role: "analyst",
      tool: "execute_analytical_sql",
      query: "SELECT 1",
      status: "SUCCESS",
    });
    audit.log({
      principal: "bob@corp.test",
      role: "analyst",
      tool: "execute_analytical_sql",
      query: "SELECT 2",
      status: "SUCCESS",
    });

    await audit.flushDrivers();
    const insertCall = queries.find((q) => q.sql.includes('INSERT INTO "mcp_audit"."audit_log"'));
    expect(insertCall).toBeDefined();
    expect((insertCall!.params![0] as string[]).length).toBe(2);
    expect((insertCall!.params![1] as string[])).toEqual(["pod-a-1", "pod-a-1"]);
    expect(pgSink.getStats()).toMatchObject({ queued: 0, written: 2, failed: 0, healthy: true });
    expect(
      metrics.getCounter("mcp_secure_db_audit_sink_written_total", { sink: "postgres" })
    ).toBe(2);

    await audit.closeDrivers();
  });

  it("WebhookAuditSink batches and signs requests with HMAC-SHA256", async () => {
    const received: Array<{ sig: string; body: any; raw: string }> = [];
    const secret = "super-secret-webhook-signing-key";

    const srv = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const raw = Buffer.concat(chunks).toString("utf8");
        received.push({
          sig: String(req.headers["x-mcp-audit-signature"] ?? ""),
          body: JSON.parse(raw),
          raw,
        });
        res.writeHead(200, { "content-type": "application/json" });
        res.end('{"ok":true}');
      });
    });
    servers.push(srv);
    await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
    const addr = srv.address() as { port: number };

    const audit = new AuditLogger({ enablePersistence: false });
    const sink = new WebhookAuditSink({
      url: `http://127.0.0.1:${addr.port}/ingest`,
      hmacSecret: secret,
      replicaId: "pod-b-2",
      batchSize: 5,
      flushIntervalMs: 5000,
    });
    audit.registerDriver(sink);
    await audit.initDrivers();

    audit.log({
      principal: "alice@corp.test",
      role: "analyst",
      query: "SELECT COUNT(*) FROM customers",
      status: "SUCCESS",
    });

    await audit.closeDrivers();
    expect(received.length).toBe(1);
    expect(received[0].body.replicaId).toBe("pod-b-2");
    expect(received[0].body.entries.length).toBe(1);
    const expectedSig =
      "sha256=" + crypto.createHmac("sha256", secret).update(received[0].raw, "utf8").digest("hex");
    expect(received[0].sig).toBe(expectedSig);
  });

  it("fails closed via assertWritable when sink queue fills or delivery fails", async () => {
    const failingPool = {
      query: async (sql: string) => {
        if (sql.includes("INSERT INTO")) throw new Error("disk full");
        return { rows: [{ writable: true }] };
      },
    } as any;

    const audit = new AuditLogger({ enablePersistence: false, failClosed: true });
    const sink = new PostgresAuditSink({
      pool: failingPool,
      maxQueueSize: 10,
      batchSize: 10,
      flushIntervalMs: 5000,
    });
    audit.registerDriver(sink);
    await audit.initDrivers();

    audit.log({
      principal: "alice@corp.test",
      role: "analyst",
      query: "SELECT 1",
      status: "SUCCESS",
    });
    await expect(sink.flush()).rejects.toThrow(/disk full/);
    expect(() => audit.assertWritable()).toThrow(/AuditUnavailable/);
    await audit.closeDrivers();
  });
});
