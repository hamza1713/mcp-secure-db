/**
 * Optional OpenTelemetry export: one span per MCP tool call and one log record
 * per audit entry, sent over OTLP/HTTP to a collector (Datadog, Splunk,
 * Grafana, ...).
 *
 * Off unless MCP_SECURE_DB_OTEL_ENABLED=true. When off, no OpenTelemetry module
 * is loaded: every import below is type-only or dynamic. Exporters read the
 * standard OTEL_EXPORTER_OTLP_* environment variables.
 *
 * Delivery is best effort (at most once). The local hash-chained audit file
 * stays the record of truth; exported audit records carry seq / prevHash /
 * entryHash so a SIEM can detect gaps.
 */
import crypto from "node:crypto";
import type { Span, Tracer } from "@opentelemetry/api";
import type { Logger } from "@opentelemetry/api-logs";
import type { SpanExporter } from "@opentelemetry/sdk-trace-base";
import type { LogRecordExporter } from "@opentelemetry/sdk-logs";
import type { AuditLogEntry } from "../types.js";
import { redactSensitiveLiterals } from "../database/audit.js";
import { baseRoleOf } from "../security/identity.js";
import type { MetricsRegistry } from "./metrics.js";

/**
 * Attribute names from the OpenTelemetry GenAI / MCP semantic conventions.
 * Those conventions are still marked "Development", so names live here in one
 * place in case they change.
 */
export const SEMCONV = {
  MCP_METHOD_NAME: "mcp.method.name",
  MCP_SESSION_ID: "mcp.session.id",
  GEN_AI_TOOL_NAME: "gen_ai.tool.name",
  GEN_AI_OPERATION_NAME: "gen_ai.operation.name",
  ERROR_TYPE: "error.type",
  DB_SYSTEM_NAME: "db.system.name",
  DB_QUERY_TEXT: "db.query.text",
  DB_RETURNED_ROWS: "db.response.returned_rows",
} as const;

export interface ToolSpanStart {
  tool: string;
  role: string;
  principal: string;
  /** Verified agent acting for the principal (never a metric label). */
  agentId?: string;
  sessionId?: string;
  /** W3C traceparent from the caller (params._meta.traceparent), if any. */
  traceparent?: string;
  dbSystem: "sqlite" | "postgresql";
  /** Ad-hoc SQL, attached only when MCP_SECURE_DB_OTEL_INCLUDE_SQL=true (redacted). */
  queryText?: string;
}

export interface ToolSpanEnd {
  isError: boolean;
  /** Short error class, e.g. "RateLimitExceeded" or "SecurityASTViolation". */
  errorType?: string;
  returnedRows?: number;
}

export interface ToolSpan {
  end(outcome: ToolSpanEnd): void;
}

export interface Telemetry {
  readonly enabled: boolean;
  startToolSpan(start: ToolSpanStart): ToolSpan;
  emitAudit(entry: AuditLogEntry): void;
  forceFlush(): Promise<void>;
  shutdown(): Promise<void>;
}

const NOOP_SPAN: ToolSpan = { end() {} };

export const noopTelemetry: Telemetry = {
  enabled: false,
  startToolSpan: () => NOOP_SPAN,
  emitAudit: () => {},
  forceFlush: async () => {},
  shutdown: async () => {},
};

export interface TelemetryOptions {
  serviceVersion: string;
  metrics?: MetricsRegistry;
  /** Override exporters (tests). Defaults to OTLP/HTTP exporters. */
  spanExporter?: SpanExporter;
  logExporter?: LogRecordExporter;
  /** Export each record immediately instead of batching (tests). */
  simpleProcessors?: boolean;
  includeSql?: boolean;
  /** Secret used to hash principals in spans (defaults to MCP_SECURE_DB_REDIS_KEY_SECRET). */
  principalHashSecret?: string;
}

const TRACEPARENT_REGEX = /^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/;

function hashPrincipal(principal: string, secret?: string): string {
  const digest = secret
    ? crypto.createHmac("sha256", secret).update(principal, "utf8").digest("hex")
    : crypto.createHash("sha256").update(principal, "utf8").digest("hex");
  return digest.slice(0, 32);
}

/** Wraps an exporter so failed exports are counted instead of disappearing. */
function countingExporter<T extends { export: (items: any, cb: (r: { code: number }) => void) => void }>(
  exporter: T,
  signal: "traces" | "logs",
  metrics?: MetricsRegistry
): T {
  const original = exporter.export.bind(exporter);
  exporter.export = (items: any[], cb: (r: { code: number }) => void) =>
    original(items, (result) => {
      if (result.code !== 0) {
        metrics?.incCounter(
          "mcp_secure_db_telemetry_export_failures_total",
          "Telemetry records that failed to export (best-effort delivery).",
          { signal },
          Array.isArray(items) ? items.length : 1
        );
      }
      cb(result);
    });
  return exporter;
}

/** Builds an active Telemetry. Loads OpenTelemetry modules on demand. */
export async function initTelemetry(options: TelemetryOptions): Promise<Telemetry> {
  const api = await import("@opentelemetry/api");
  const { resourceFromAttributes } = await import("@opentelemetry/resources");
  const traceSdk = await import("@opentelemetry/sdk-trace-base");
  const logsSdk = await import("@opentelemetry/sdk-logs");
  const { SeverityNumber } = await import("@opentelemetry/api-logs");

  const resource = resourceFromAttributes({
    "service.name": "mcp-secure-db",
    "service.version": options.serviceVersion,
  });

  const spanExporter = countingExporter(
    options.spanExporter ??
      new (await import("@opentelemetry/exporter-trace-otlp-http")).OTLPTraceExporter(),
    "traces",
    options.metrics
  );
  const logExporter = countingExporter(
    options.logExporter ??
      new (await import("@opentelemetry/exporter-logs-otlp-http")).OTLPLogExporter(),
    "logs",
    options.metrics
  );

  const tracerProvider = new traceSdk.BasicTracerProvider({
    resource,
    spanProcessors: [
      options.simpleProcessors
        ? new traceSdk.SimpleSpanProcessor(spanExporter)
        : new traceSdk.BatchSpanProcessor(spanExporter),
    ],
  });
  const loggerProvider = new logsSdk.LoggerProvider({
    resource,
    processors: [
      options.simpleProcessors
        ? new logsSdk.SimpleLogRecordProcessor({ exporter: logExporter })
        : new logsSdk.BatchLogRecordProcessor({ exporter: logExporter }),
    ],
  });
  // Providers are used directly (not registered globally) so this module never
  // changes OpenTelemetry state that the host application may own.
  const tracer: Tracer = tracerProvider.getTracer("mcp-secure-db", options.serviceVersion);
  const logger: Logger = loggerProvider.getLogger("mcp-secure-db.audit", options.serviceVersion);
  const includeSql = options.includeSql ?? false;
  const secret =
    options.principalHashSecret ?? (process.env.MCP_SECURE_DB_REDIS_KEY_SECRET?.trim() || undefined);

  return {
    enabled: true,
    startToolSpan(start) {
      let parent = api.context.active();
      const tp = start.traceparent?.trim().toLowerCase();
      const m = tp ? TRACEPARENT_REGEX.exec(tp) : null;
      if (m && !/^0+$/.test(m[1]) && !/^0+$/.test(m[2])) {
        parent = api.trace.setSpanContext(parent, {
          traceId: m[1],
          spanId: m[2],
          traceFlags: Number.parseInt(m[3], 16),
          isRemote: true,
        });
      }
      const attributes: Record<string, string | number> = {
        [SEMCONV.MCP_METHOD_NAME]: "tools/call",
        [SEMCONV.GEN_AI_TOOL_NAME]: start.tool,
        [SEMCONV.GEN_AI_OPERATION_NAME]: "execute_tool",
        [SEMCONV.DB_SYSTEM_NAME]: start.dbSystem,
        "mcp_secure_db.role": baseRoleOf(start.role),
        "mcp_secure_db.principal_hash": hashPrincipal(start.principal, secret),
      };
      if (start.sessionId) attributes[SEMCONV.MCP_SESSION_ID] = start.sessionId;
      if (start.agentId) attributes["mcp_secure_db.agent_id"] = start.agentId;
      if (includeSql && start.queryText) {
        attributes[SEMCONV.DB_QUERY_TEXT] = redactSensitiveLiterals(start.queryText).slice(0, 4096);
      }
      const span: Span = tracer.startSpan(
        `tools/call ${start.tool}`,
        { kind: api.SpanKind.SERVER, attributes },
        parent
      );
      return {
        end(outcome) {
          if (typeof outcome.returnedRows === "number") {
            span.setAttribute(SEMCONV.DB_RETURNED_ROWS, outcome.returnedRows);
          }
          if (outcome.isError) {
            const type = outcome.errorType || "tool_error";
            span.setAttribute(SEMCONV.ERROR_TYPE, type);
            span.setStatus({ code: api.SpanStatusCode.ERROR, message: type });
          }
          span.end();
        },
      };
    },
    emitAudit(entry) {
      const attributes: Record<string, string | number | boolean> = {};
      for (const [key, value] of Object.entries(entry)) {
        if (value === undefined || value === null) continue;
        if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
          attributes[`mcp_secure_db.audit.${key}`] = value;
        }
      }
      const blocked = typeof entry.status === "string" && entry.status.startsWith("BLOCKED");
      logger.emit({
        severityNumber: blocked || entry.status === "ERROR" ? SeverityNumber.WARN : SeverityNumber.INFO,
        severityText: blocked || entry.status === "ERROR" ? "WARN" : "INFO",
        body: "mcp_secure_db.audit",
        attributes,
      });
    },
    async forceFlush() {
      await Promise.all([tracerProvider.forceFlush(), loggerProvider.forceFlush()]);
    },
    async shutdown() {
      await Promise.allSettled([tracerProvider.shutdown(), loggerProvider.shutdown()]);
    },
  };
}

/**
 * Telemetry configured from the environment. Starts initialising in the
 * background when MCP_SECURE_DB_OTEL_ENABLED=true; calls made before it is
 * ready are not exported. Returns `noopTelemetry` otherwise.
 */
export function telemetryFromEnv(options: Omit<TelemetryOptions, "includeSql">): Telemetry {
  if (process.env.MCP_SECURE_DB_OTEL_ENABLED?.trim() !== "true") return noopTelemetry;
  let active: Telemetry = noopTelemetry;
  const ready = initTelemetry({
    ...options,
    includeSql: process.env.MCP_SECURE_DB_OTEL_INCLUDE_SQL?.trim() === "true",
  }).then(
    (t) => {
      active = t;
    },
    (err) => {
      process.stderr.write(
        `[mcp-secure-db] OpenTelemetry disabled: initialisation failed: ${err?.message ?? err}\n`
      );
    }
  );
  return {
    get enabled() {
      return active.enabled;
    },
    startToolSpan: (s) => active.startToolSpan(s),
    emitAudit: (e) => active.emitAudit(e),
    forceFlush: async () => {
      await ready;
      await active.forceFlush();
    },
    shutdown: async () => {
      await ready;
      await active.shutdown();
    },
  };
}
