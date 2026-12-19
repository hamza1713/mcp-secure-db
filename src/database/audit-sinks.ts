/**
 * Buffered audit drivers with per-entry confirmation for mandatory releases.
 *
 * Allows multi-replica deployments to ship tamper-evident hash-chained audit
 * entries centrally to PostgreSQL or a signed HTTP/SIEM webhook without
 * blocking the Node.js event loop on synchronous per-pod disk I/O.
 */
import crypto from "node:crypto";
import os from "node:os";
import type pg from "pg";
import type { AuditLogEntry } from "../types.js";
import type { MetricsRegistry } from "../observability/metrics.js";

export interface AuditSinkStats {
  queued: number;
  written: number;
  failed: number;
  healthy: boolean;
}

export interface AuditSinkDriver {
  readonly name: string;
  init(): Promise<void>;
  enqueue(entry: AuditLogEntry): boolean;
  confirm?(entry: AuditLogEntry): Promise<void>;
  flush(): Promise<void>;
  close(): Promise<void>;
  getStats(): AuditSinkStats;
}

export function defaultReplicaId(): string {
  const host = os.hostname().slice(0, 32).replace(/[^a-zA-Z0-9._-]/g, "_");
  const rand = crypto.randomBytes(4).toString("hex");
  return `${host}-${process.pid}-${rand}`;
}

const SAFE_PG_IDENT = /^[a-z_][a-z0-9_]*$/;

function quotePgIdent(id: string): string {
  if (!SAFE_PG_IDENT.test(id)) {
    throw new Error(`ConfigurationError: unsafe PostgreSQL audit identifier '${id}'.`);
  }
  return `"${id}"`;
}

abstract class BufferedAuditSink implements AuditSinkDriver {
  public abstract readonly name: string;
  protected readonly replicaId: string;
  protected readonly batchSize: number;
  protected readonly flushIntervalMs: number;
  protected readonly maxQueueSize: number;
  protected readonly metrics?: MetricsRegistry;

  protected queue: AuditLogEntry[] = [];
  protected written = 0;
  protected failed = 0;
  protected healthy = true;
  private timer?: ReturnType<typeof setInterval>;
  private flushInFlight: Promise<void> | null = null;
  private closed = false;
  private readonly receipts = new Map<AuditLogEntry, {
    resolve: () => void;
    reject: (error: unknown) => void;
  }>();

  constructor(opts: {
    replicaId?: string;
    batchSize?: number;
    flushIntervalMs?: number;
    maxQueueSize?: number;
    metrics?: MetricsRegistry;
  }) {
    this.replicaId = opts.replicaId ?? defaultReplicaId();
    this.batchSize = Math.max(1, opts.batchSize ?? 50);
    this.flushIntervalMs = Math.max(50, opts.flushIntervalMs ?? 250);
    this.maxQueueSize = Math.max(10, opts.maxQueueSize ?? 4096);
    this.metrics = opts.metrics;
  }

  public async init(): Promise<void> {
    await this.onInit();
    if (!this.timer && !this.closed) {
      this.timer = setInterval(() => {
        void this.flush().catch(() => {});
      }, this.flushIntervalMs);
      this.timer.unref?.();
    }
  }

  protected abstract onInit(): Promise<void>;
  protected abstract writeBatch(batch: AuditLogEntry[]): Promise<void>;

  public enqueue(entry: AuditLogEntry): boolean {
    if (this.closed) return false;
    if (this.queue.length >= this.maxQueueSize) {
      this.failed += 1;
      this.healthy = false;
      this.metrics?.incCounter(
        "mcp_secure_db_audit_sink_errors_total",
        "Audit sink enqueue or delivery failures.",
        { sink: this.name, reason: "queue_full" }
      );
      return false;
    }
    this.queue.push(entry);
    if (this.queue.length >= this.batchSize) {
      void this.flush().catch(() => {});
    }
    return true;
  }

  public confirm(entry: AuditLogEntry): Promise<void> {
    return new Promise((resolve, reject) => {
      this.receipts.set(entry, { resolve, reject });
      if (!this.enqueue(entry)) {
        this.receipts.delete(entry);
        reject(new Error("Audit queue unavailable"));
        return;
      }
      void this.flush().catch(() => {});
    });
  }

  public async flush(): Promise<void> {
    while (this.flushInFlight) {
      await this.flushInFlight;
      if (this.queue.length === 0) return;
    }
    const run = async () => {
      while (this.queue.length > 0) {
        const batch = this.queue.slice(0, this.batchSize);
        try {
          await this.writeBatch(batch);
          this.queue.splice(0, batch.length);
          for (const entry of batch) {
            this.receipts.get(entry)?.resolve();
            this.receipts.delete(entry);
          }
          this.written += batch.length;
          this.healthy = true;
          this.metrics?.incCounter(
            "mcp_secure_db_audit_sink_written_total",
            "Audit entries successfully delivered to centralized sinks.",
            { sink: this.name },
            batch.length
          );
        } catch (err) {
          // Retain the queue for retry, but never release a waiting caller later.
          for (const receipt of this.receipts.values()) receipt.reject(err);
          this.receipts.clear();
          this.failed += batch.length;
          this.healthy = false;
          this.metrics?.incCounter(
            "mcp_secure_db_audit_sink_errors_total",
            "Audit sink enqueue or delivery failures.",
            { sink: this.name, reason: "write_failed" },
            batch.length
          );
          throw err;
        }
      }
    };
    this.flushInFlight = run().finally(() => {
      this.flushInFlight = null;
    });
    await this.flushInFlight;
  }

  public async close(): Promise<void> {
    this.closed = true;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = undefined;
    }
    try {
      await this.flush();
    } catch {
      // Best-effort drain on shutdown; failures already counted.
    }
  }

  public getStats(): AuditSinkStats {
    return {
      queued: this.queue.length,
      written: this.written,
      failed: this.failed,
      healthy: !this.closed && this.healthy && this.queue.length < this.maxQueueSize,
    };
  }
}

export interface PostgresAuditSinkOptions {
  pool: pg.Pool;
  requireReceipts?: boolean;
  schema?: string;
  table?: string;
  replicaId?: string;
  batchSize?: number;
  flushIntervalMs?: number;
  maxQueueSize?: number;
  metrics?: MetricsRegistry;
}

/**
 * Append-only PostgreSQL audit table sink (`mcp_audit.audit_log` by default).
 * Uses `(replica_id, seq)` uniqueness so multiple pods never collide on sequence numbers.
 */
export class PostgresAuditSink extends BufferedAuditSink {
  public readonly name = "postgres";
  private readonly pool: pg.Pool;
  private readonly requireReceipts: boolean;
  private readonly schema: string;
  private readonly table: string;
  private readonly fqTable: string;

  constructor(opts: PostgresAuditSinkOptions) {
    super(opts);
    this.pool = opts.pool;
    this.requireReceipts = opts.requireReceipts ?? false;
    this.schema = (opts.schema ?? "mcp_audit").toLowerCase();
    this.table = (opts.table ?? "audit_log").toLowerCase();
    this.fqTable = `${quotePgIdent(this.schema)}.${quotePgIdent(this.table)}`;
  }

  protected async onInit(): Promise<void> {
    // DDL is performed by the operator. The writer needs INSERT and receipt columns
    // for the explicit ON CONFLICT target, but never CREATE, UPDATE or DELETE.
    const { rows } = await this.pool.query(
      `SELECT has_table_privilege(current_user, $1, 'INSERT')
         AND has_column_privilege(current_user, $1, 'id', 'SELECT')
         AND (NOT $2::boolean OR (has_column_privilege(current_user, $1, 'replica_id', 'SELECT')
         AND has_column_privilege(current_user, $1, 'entry_hash', 'SELECT')))
         AND current_setting('transaction_read_only') = 'off' AS writable`,
      [this.fqTable, this.requireReceipts]
    );
    if (rows[0]?.writable !== true) {
      throw new Error("AuditUnavailable: provision a writable audit destination and append-only role.");
    }
  }

  protected async writeBatch(batch: AuditLogEntry[]): Promise<void> {
    const ids: string[] = [];
    const replicaIds: string[] = [];
    const seqs: number[] = [];
    const prevHashes: string[] = [];
    const entryHashes: string[] = [];
    const hashAlgs: string[] = [];
    const timestamps: string[] = [];
    const principals: string[] = [];
    const roles: string[] = [];
    const agentIds: Array<string | null> = [];
    const tenantIds: Array<string | null> = [];
    const tools: Array<string | null> = [];
    const statuses: string[] = [];
    const rulesFired: Array<string | null> = [];
    const rowCounts: Array<number | null> = [];
    const execMs: Array<number | null> = [];
    const queries: string[] = [];
    const reasons: Array<string | null> = [];
    const payloads: string[] = [];

    for (const e of batch) {
      ids.push(e.id);
      replicaIds.push(this.replicaId);
      seqs.push(e.seq ?? 0);
      prevHashes.push(e.prevHash ?? "");
      entryHashes.push(e.entryHash ?? "");
      hashAlgs.push(e.hashAlg ?? "sha256");
      timestamps.push(e.timestamp);
      principals.push(e.principal);
      roles.push(e.role);
      agentIds.push(e.agentId ?? null);
      tenantIds.push(e.tenantId ?? null);
      tools.push(e.tool ?? null);
      statuses.push(e.status);
      rulesFired.push(e.ruleFired ?? null);
      rowCounts.push(e.rowCount ?? null);
      execMs.push(e.executionTimeMs ?? null);
      queries.push(e.query);
      reasons.push(e.reason ?? null);
      payloads.push(JSON.stringify({ ...e, replicaId: this.replicaId }));
    }

    await this.pool.query(
      `
      INSERT INTO ${this.fqTable} (
        id, replica_id, seq, prev_hash, entry_hash, hash_alg, ts,
        principal, role, agent_id, tenant_id, tool, status, rule_fired,
        row_count, execution_time_ms, query, reason, payload
      )
      SELECT * FROM UNNEST(
        $1::text[], $2::text[], $3::bigint[], $4::text[], $5::text[], $6::text[], $7::timestamptz[],
        $8::text[], $9::text[], $10::text[], $11::text[], $12::text[], $13::text[], $14::text[],
        $15::int4[], $16::float8[], $17::text[], $18::text[], $19::jsonb[]
      )
      ON CONFLICT (id) DO NOTHING
      `,
      [
        ids,
        replicaIds,
        seqs,
        prevHashes,
        entryHashes,
        hashAlgs,
        timestamps,
        principals,
        roles,
        agentIds,
        tenantIds,
        tools,
        statuses,
        rulesFired,
        rowCounts,
        execMs,
        queries,
        reasons,
        payloads,
      ]
    );
    if (!this.requireReceipts && !batch.some((e) => e.status === "RELEASE_INTENT")) return;
    // A conflicting ID may be a retry after a lost reply. Check the committed row.
    const { rows } = await this.pool.query<{ id: string; replica_id: string; entry_hash: string }>(
      `SELECT id, replica_id, entry_hash FROM ${this.fqTable} WHERE id = ANY($1::text[])`,
      [ids]
    );
    const stored = new Map(rows.map((row) => [row.id, row]));
    for (const entry of batch) {
      const row = stored.get(entry.id);
      if (!row || row.replica_id !== this.replicaId || !entry.entryHash || row.entry_hash !== entry.entryHash) {
        throw new Error("Audit receipt missing or mismatched");
      }
    }
  }
}

export interface WebhookAuditSinkOptions {
  url: string;
  hmacSecret?: string;
  replicaId?: string;
  batchSize?: number;
  flushIntervalMs?: number;
  maxQueueSize?: number;
  timeoutMs?: number;
  metrics?: MetricsRegistry;
  fetchFn?: typeof fetch;
}

/**
 * Signed HTTP/SIEM webhook audit sink with batching and bounded exponential backoff retries.
 */
export class WebhookAuditSink extends BufferedAuditSink {
  public readonly name = "webhook";
  private readonly url: string;
  private readonly hmacSecret?: string;
  private readonly timeoutMs: number;
  private readonly fetchFn: typeof fetch;

  constructor(opts: WebhookAuditSinkOptions) {
    super(opts);
    if (!/^https?:\/\//.test(opts.url)) {
      throw new Error(`ConfigurationError: invalid audit webhook URL '${opts.url}'.`);
    }
    this.url = opts.url;
    this.hmacSecret = opts.hmacSecret?.trim() || undefined;
    this.timeoutMs = Math.max(500, opts.timeoutMs ?? 3000);
    this.fetchFn = opts.fetchFn ?? fetch;
  }

  protected async onInit(): Promise<void> {
    // No startup network call; delivery health is tracked on batch POST.
  }

  protected async writeBatch(batch: AuditLogEntry[]): Promise<void> {
    const body = JSON.stringify({
      source: "mcp-secure-db",
      replicaId: this.replicaId,
      sentAt: new Date().toISOString(),
      entries: batch,
    });
    const headers: Record<string, string> = {
      "content-type": "application/json",
    };
    if (this.hmacSecret) {
      const sig = crypto.createHmac("sha256", this.hmacSecret).update(body, "utf8").digest("hex");
      headers["x-mcp-audit-signature"] = `sha256=${sig}`;
    }

    let lastErr: unknown;
    const expected = batch.some((entry) => entry.status === "RELEASE_INTENT")
      ? crypto.createHash("sha256").update(body).digest("hex") : undefined;
    const delays = [50, 150];
    for (let attempt = 0; attempt <= delays.length; attempt++) {
      try {
        const res = await this.fetchFn(this.url, {
          method: "POST",
          ...(expected ? { redirect: "error" as const } : {}),
          headers,
          body,
          signal: AbortSignal.timeout(this.timeoutMs),
        });
        if (res.ok) {
          if (expected && (res.status === 202 || res.headers.get("x-mcp-audit-receipt") !== expected)) {
            throw new Error("Audit receipt missing or mismatched");
          }
          return;
        }
        lastErr = new Error(`Audit webhook returned HTTP ${res.status}`);
        if (res.status >= 400 && res.status < 500 && res.status !== 429) {
          throw lastErr;
        }
      } catch (err) {
        lastErr = err;
      }
      if (attempt < delays.length) {
        await new Promise((r) => setTimeout(r, delays[attempt]));
      }
    }
    throw lastErr instanceof Error ? lastErr : new Error(String(lastErr));
  }
}
