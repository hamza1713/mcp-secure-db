/**
 * Phase 1 / M2: OpenTelemetry spans for tool calls and audit export over OTLP.
 */
import { describe, it, expect } from "vitest";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import type { AddressInfo } from "node:net";
import { InMemorySpanExporter } from "@opentelemetry/sdk-trace-base";
import { InMemoryLogRecordExporter } from "@opentelemetry/sdk-logs";
import { initTelemetry, noopTelemetry, SEMCONV } from "../src/observability/telemetry.js";
import { createSecureMcpServer, type SecureMcpServerInstance } from "../src/index.js";
import { AuditLogger } from "../src/database/audit.js";
import { MetricsRegistry } from "../src/observability/metrics.js";

async function callTool(
  instance: SecureMcpServerInstance,
  name: string,
  args: Record<string, unknown>,
  meta?: Record<string, unknown>
) {
  const res = await instance.server.fetch(
    new Request("http://localhost/mcp", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        authorization: "Bearer token-analyst-demo",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name, arguments: args, ...(meta ? { _meta: meta } : {}) },
      }),
    })
  );
  await res.text();
}

async function setup(includeSql = false) {
  const spans = new InMemorySpanExporter();
  const logs = new InMemoryLogRecordExporter();
  const telemetry = await initTelemetry({
    serviceVersion: "test",
    spanExporter: spans,
    logExporter: logs,
    simpleProcessors: true,
    includeSql,
  });
  const instance = createSecureMcpServer({
    telemetry,
    audit: new AuditLogger({ enablePersistence: false }),
  });
  return { spans, logs, telemetry, instance };
}

describe("OpenTelemetry tool-call spans", () => {
  it("records one SERVER span per tool call with MCP and database attributes", async () => {
    const { spans, telemetry, instance } = await setup();
    try {
      await callTool(instance, "execute_analytical_sql", {
        query: "SELECT id, name FROM customers WHERE name = 'Acme Corp' ORDER BY id",
      });
      await telemetry.forceFlush();
      const [span] = spans.getFinishedSpans();
      expect(span.name).toBe("tools/call execute_analytical_sql");
      expect(span.kind).toBe(1); // SpanKind.SERVER
      expect(span.attributes).toMatchObject({
        [SEMCONV.MCP_METHOD_NAME]: "tools/call",
        [SEMCONV.GEN_AI_TOOL_NAME]: "execute_analytical_sql",
        [SEMCONV.GEN_AI_OPERATION_NAME]: "execute_tool",
        [SEMCONV.DB_SYSTEM_NAME]: "sqlite",
        [SEMCONV.DB_RETURNED_ROWS]: 1,
        "mcp_secure_db.role": "analyst",
      });
      // Principals are hashed and SQL text is off by default
      expect(span.attributes["mcp_secure_db.principal_hash"]).toMatch(/^[0-9a-f]{32}$/);
      expect(JSON.stringify(span.attributes)).not.toContain("analyst@demo.internal");
      expect(span.attributes[SEMCONV.DB_QUERY_TEXT]).toBeUndefined();
      expect(span.status.code).not.toBe(2);
    } finally {
      await instance.engine.close();
      await telemetry.shutdown();
    }
  });

  it("marks blocked calls as errors with an error type", async () => {
    const { spans, telemetry, instance } = await setup();
    try {
      await callTool(instance, "execute_analytical_sql", { query: "DROP TABLE customers" });
      await telemetry.forceFlush();
      const [span] = spans.getFinishedSpans();
      expect(span.status.code).toBe(2); // ERROR
      expect(String(span.attributes[SEMCONV.ERROR_TYPE])).toMatch(/^[A-Za-z][A-Za-z0-9_]*$/);
    } finally {
      await instance.engine.close();
      await telemetry.shutdown();
    }
  });

  it("continues the caller's trace from params._meta.traceparent", async () => {
    const { spans, telemetry, instance } = await setup();
    const traceId = "4bf92f3577b34da6a3ce929d0e0e4736";
    try {
      await callTool(instance, "whoami", {}, { traceparent: `00-${traceId}-00f067aa0ba902b7-01` });
      await telemetry.forceFlush();
      const [span] = spans.getFinishedSpans();
      expect(span.spanContext().traceId).toBe(traceId);
    } finally {
      await instance.engine.close();
      await telemetry.shutdown();
    }
  });

  it("includes redacted SQL text only when MCP_SECURE_DB_OTEL_INCLUDE_SQL is on", async () => {
    const { spans, telemetry, instance } = await setup(true);
    try {
      await callTool(instance, "execute_analytical_sql", {
        query: "SELECT id FROM customers WHERE name = 'billing@acme.example.com'",
      });
      await telemetry.forceFlush();
      const text = String(spans.getFinishedSpans()[0].attributes[SEMCONV.DB_QUERY_TEXT]);
      expect(text).toContain("SELECT id FROM customers");
      expect(text).not.toContain("billing@acme.example.com");
    } finally {
      await instance.engine.close();
      await telemetry.shutdown();
    }
  });
});

describe("Audit export", () => {
  it("emits every signed audit entry as a log record carrying the hash chain", async () => {
    const { logs, telemetry, instance } = await setup();
    try {
      await callTool(instance, "execute_analytical_sql", { query: "SELECT id FROM customers" });
      await callTool(instance, "execute_analytical_sql", { query: "DROP TABLE customers" });
      await telemetry.forceFlush();
      const records = logs.getFinishedLogRecords();
      expect(records.length).toBeGreaterThanOrEqual(2);
      const attrs = records.map((r) => r.attributes as Record<string, unknown>);
      for (const a of attrs) {
        expect(a["mcp_secure_db.audit.entryHash"]).toMatch(/^[0-9a-f]{64}$/);
        expect(a["mcp_secure_db.audit.prevHash"]).toMatch(/^[0-9a-f]{64}$/);
      }
      // Consecutive records link: each prevHash equals the previous entryHash
      for (let i = 1; i < attrs.length; i++) {
        expect(attrs[i]["mcp_secure_db.audit.prevHash"]).toBe(attrs[i - 1]["mcp_secure_db.audit.entryHash"]);
      }
      expect(attrs.some((a) => String(a["mcp_secure_db.audit.status"]).startsWith("BLOCKED"))).toBe(true);
      expect(records.every((r) => r.body === "mcp_secure_db.audit")).toBe(true);
    } finally {
      await instance.engine.close();
      await telemetry.shutdown();
    }
  });

  it("delivers audit records to an OTLP/HTTP collector", async () => {
    const received: Array<{ url: string; body: string }> = [];
    const collector = http.createServer((req, res) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        received.push({ url: req.url ?? "", body });
        res.writeHead(200, { "content-type": "application/json" });
        res.end("{}");
      });
    });
    await new Promise<void>((r) => collector.listen(0, "127.0.0.1", r));
    const { port } = collector.address() as AddressInfo;
    const { OTLPLogExporter } = await import("@opentelemetry/exporter-logs-otlp-http");
    const telemetry = await initTelemetry({
      serviceVersion: "test",
      spanExporter: new InMemorySpanExporter(),
      logExporter: new OTLPLogExporter({ url: `http://127.0.0.1:${port}/v1/logs` }),
      simpleProcessors: true,
    });
    const audit = new AuditLogger({ enablePersistence: false });
    audit.addSink((e) => telemetry.emitAudit(e));
    try {
      const entry = audit.log({
        principal: "otlp-test",
        role: "analyst",
        tool: "execute_analytical_sql",
        query: "SELECT 1",
        status: "SUCCESS",
      });
      await telemetry.forceFlush();
      // The HTTP request can complete just after the flush resolves
      for (let i = 0; i < 50 && !received.some((r) => r.url === "/v1/logs"); i++) {
        await new Promise((r) => setTimeout(r, 100));
      }
      const logPost = received.find((r) => r.url === "/v1/logs");
      expect(logPost).toBeDefined();
      expect(logPost!.body).toContain("mcp_secure_db.audit");
      expect(logPost!.body).toContain(entry.entryHash!);
    } finally {
      await telemetry.shutdown();
      await new Promise<void>((r) => collector.close(() => r()));
    }
  });

  it("counts records that fail to export", async () => {
    const metrics = new MetricsRegistry();
    const failing = {
      export: (_items: unknown[], cb: (r: { code: number }) => void) => cb({ code: 1 }),
      shutdown: async () => {},
      forceFlush: async () => {},
    };
    const telemetry = await initTelemetry({
      serviceVersion: "test",
      metrics,
      spanExporter: new InMemorySpanExporter(),
      logExporter: failing as any,
      simpleProcessors: true,
    });
    telemetry.emitAudit({
      id: "a1",
      timestamp: new Date().toISOString(),
      principal: "p",
      role: "analyst",
      query: "SELECT 1",
      status: "SUCCESS",
    } as any);
    await telemetry.forceFlush();
    expect(
      metrics.getCounter("mcp_secure_db_telemetry_export_failures_total", { signal: "logs" })
    ).toBe(1);
    await telemetry.shutdown();
  });
});

describe("Telemetry is optional", () => {
  it("is a no-op unless MCP_SECURE_DB_OTEL_ENABLED=true", () => {
    const instance = createSecureMcpServer();
    try {
      expect(instance.telemetry).toBe(noopTelemetry);
    } finally {
      void instance.engine.close();
    }
  });

  it("src/ only imports OpenTelemetry as types or dynamically (nothing loads when disabled)", () => {
    const srcDir = path.resolve("src");
    const offenders: string[] = [];
    const walk = (dir: string) => {
      for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, ent.name);
        if (ent.isDirectory()) walk(full);
        else if (full.endsWith(".ts")) {
          const src = fs.readFileSync(full, "utf8");
          for (const m of src.matchAll(/^import\s+(?!type\b)[^;]*?from\s+["'](@opentelemetry\/[^"']+)["']/gm)) {
            offenders.push(`${path.relative(srcDir, full)}: ${m[1]}`);
          }
        }
      }
    };
    walk(srcDir);
    expect(offenders).toEqual([]);
  });
});

describe("Telemetry from environment settings (CLI over HTTP)", () => {
  it("exports traces and audit logs to the OTEL_EXPORTER_OTLP_ENDPOINT collector", async () => {
    const { spawn } = await import("node:child_process");
    const received: string[] = [];
    const collector = http.createServer((req, res) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        received.push(`${req.url} ${body}`);
        res.writeHead(200, { "content-type": "application/json" });
        res.end("{}");
      });
    });
    await new Promise<void>((r) => collector.listen(0, "127.0.0.1", r));
    const collectorPort = (collector.address() as AddressInfo).port;
    const port = 19000 + Math.floor(Math.random() * 900);
    const child = spawn(
      process.execPath,
      [path.resolve("dist/cli.js"), "--transport", "http", "--port", String(port)],
      {
        env: {
          ...process.env,
          VITEST: "",
          MCP_SECURE_DB_ALLOW_DEMO_TOKENS: "true",
          MCP_SECURE_DB_AUDIT_PATH: "tests/scratch/vitest-otel-audit.jsonl",
          MCP_SECURE_DB_OTEL_ENABLED: "true",
          OTEL_EXPORTER_OTLP_ENDPOINT: `http://127.0.0.1:${collectorPort}`,
          OTEL_BSP_SCHEDULE_DELAY: "100",
          OTEL_BLRP_SCHEDULE_DELAY: "100",
        },
        stdio: "ignore",
      }
    );
    try {
      const base = `http://127.0.0.1:${port}`;
      let up = false;
      for (let i = 0; i < 60 && !up; i++) {
        try {
          up = (await fetch(`${base}/readyz`)).ok;
        } catch {
          await new Promise((r) => setTimeout(r, 250));
        }
      }
      expect(up).toBe(true);
      // Give background initialisation a moment, then make a call
      await new Promise((r) => setTimeout(r, 500));
      const res = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
          authorization: "Bearer token-analyst-demo",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "execute_analytical_sql", arguments: { query: "SELECT id FROM customers" } },
        }),
      });
      await res.text();
      for (let i = 0; i < 60; i++) {
        const hasTrace = received.some((r) => r.startsWith("/v1/traces") && r.includes("execute_analytical_sql"));
        const hasLog = received.some((r) => r.startsWith("/v1/logs") && r.includes("mcp_secure_db.audit"));
        if (hasTrace && hasLog) break;
        await new Promise((r) => setTimeout(r, 100));
      }
      expect(received.some((r) => r.startsWith("/v1/traces") && r.includes("execute_analytical_sql"))).toBe(true);
      expect(received.some((r) => r.startsWith("/v1/logs") && r.includes("mcp_secure_db.audit"))).toBe(true);
    } finally {
      child.kill();
      await new Promise<void>((r) => collector.close(() => r()));
    }
  }, 30000);
});
