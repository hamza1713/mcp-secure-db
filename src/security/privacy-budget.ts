/**
 * Per-(principal, protected table) hourly aggregate privacy budget store
 * (Phase 0 P0-4).
 *
 * Bounds repeated differencing queries over `aggregates.tables` for
 * `aggregate_only` roles. Uses an in-memory store by default or Redis when
 * `rate_limiting.store: redis` is active so budgets hold across replicas.
 */
import crypto from "node:crypto";

export interface PrivacyBudgetResult {
  allowed: boolean;
  table?: string;
  used: number;
  limit: number;
}

export interface PrivacyBudgetStore {
  readonly kind: "memory" | "redis";
  consume(
    principal: string,
    tables: readonly string[],
    maxPerHour: number
  ): Promise<PrivacyBudgetResult>;
  reset(principal?: string): Promise<void>;
  close(): Promise<void>;
}

const HOUR_WINDOW_MS = 3600 * 1000;

export class MemoryPrivacyBudgetStore implements PrivacyBudgetStore {
  public readonly kind = "memory" as const;
  private buckets = new Map<string, number[]>();

  constructor(
    private readonly maxKeys = 10_000,
    private readonly now: () => number = Date.now
  ) {}

  private evictIfNeeded(now: number): void {
    if (this.buckets.size <= this.maxKeys) return;
    const cutoff = now - HOUR_WINDOW_MS;
    for (const [k, list] of this.buckets) {
      if (list.length === 0 || list[list.length - 1] <= cutoff) {
        this.buckets.delete(k);
      }
    }
    if (this.buckets.size > this.maxKeys) {
      const toDrop = this.buckets.size - this.maxKeys;
      let dropped = 0;
      for (const k of this.buckets.keys()) {
        this.buckets.delete(k);
        if (++dropped >= toDrop) break;
      }
    }
  }

  public async consume(
    principal: string,
    tables: readonly string[],
    maxPerHour: number
  ): Promise<PrivacyBudgetResult> {
    const now = this.now();
    const cutoff = now - HOUR_WINDOW_MS;
    const uniqueTables = [...new Set(tables.map((t) => t.toLowerCase()))];

    const updated = new Map<string, number[]>();
    for (const tbl of uniqueTables) {
      const key = `${principal}\0${tbl}`;
      const existing = (this.buckets.get(key) ?? []).filter((ts) => ts > cutoff);
      if (existing.length >= maxPerHour) {
        return { allowed: false, table: tbl, used: existing.length, limit: maxPerHour };
      }
      updated.set(key, [...existing, now]);
    }

    this.evictIfNeeded(now);
    let maxUsed = 0;
    for (const [k, list] of updated) {
      this.buckets.set(k, list);
      if (list.length > maxUsed) maxUsed = list.length;
    }
    return { allowed: true, used: maxUsed, limit: maxPerHour };
  }

  public async reset(principal?: string): Promise<void> {
    if (!principal) {
      this.buckets.clear();
      return;
    }
    const prefix = `${principal}\0`;
    for (const k of this.buckets.keys()) {
      if (k.startsWith(prefix)) this.buckets.delete(k);
    }
  }

  public async close(): Promise<void> {
    this.buckets.clear();
  }
}

const CONSUME_PRIVACY_LUA = `
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[1])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - window)
local used = redis.call('ZCARD', KEYS[1])
if used >= limit then return {0, used} end
local seq = redis.call('INCR', KEYS[2])
redis.call('ZADD', KEYS[1], now, now .. '-' .. seq)
redis.call('PEXPIRE', KEYS[1], window)
redis.call('PEXPIRE', KEYS[2], window)
return {1, used + 1}
`;

const LUA_SHA1 = crypto.createHash("sha1").update(CONSUME_PRIVACY_LUA, "utf8").digest("hex");

export class RedisPrivacyBudgetStore implements PrivacyBudgetStore {
  public readonly kind = "redis" as const;
  private client: any = null;
  private connecting: Promise<void> | null = null;
  private readonly prefix: string;
  private readonly url: string;
  private readonly connectTimeoutMs: number;
  private readonly keySecret: string;

  constructor(opts: {
    url: string;
    keyPrefix?: string;
    connectTimeoutSeconds?: number;
    keySecret?: string;
  }) {
    this.url = opts.url;
    this.prefix = opts.keyPrefix ?? "mcpsdb:v1:";
    this.connectTimeoutMs = Math.max(50, Math.round((opts.connectTimeoutSeconds ?? 1) * 1000));
    this.keySecret = opts.keySecret?.trim() || "mcpsdb-privacy-budget";
  }

  private async getClient(): Promise<any> {
    if (this.client?.isReady) return this.client;
    if (!this.connecting) {
      this.connecting = (async () => {
        const { createClient } = await import("@redis/client");
        const c = createClient({
          url: this.url,
          disableOfflineQueue: true,
          commandOptions: { timeout: this.connectTimeoutMs },
          socket: { connectTimeout: this.connectTimeoutMs, reconnectStrategy: false },
        });
        c.on("error", () => {});
        await c.connect();
        this.client = c;
      })().finally(() => {
        this.connecting = null;
      });
    }
    await this.connecting;
    return this.client;
  }

  private hashKey(principal: string, table: string): { zset: string; seq: string } {
    const tag = crypto
      .createHmac("sha256", this.keySecret)
      .update(`${principal}\0${table}`, "utf8")
      .digest("hex")
      .slice(0, 32);
    return {
      zset: `${this.prefix}pb:{${tag}}:w`,
      seq: `${this.prefix}pb:{${tag}}:s`,
    };
  }

  public async consume(
    principal: string,
    tables: readonly string[],
    maxPerHour: number
  ): Promise<PrivacyBudgetResult> {
    const client = await this.getClient();
    const uniqueTables = [...new Set(tables.map((t) => t.toLowerCase()))];
    let maxUsed = 0;

    for (const tbl of uniqueTables) {
      const { zset, seq } = this.hashKey(principal, tbl);
      let res: [number, number];
      try {
        res = (await client.sendCommand([
          "EVALSHA",
          LUA_SHA1,
          "2",
          zset,
          seq,
          String(maxPerHour),
          String(HOUR_WINDOW_MS),
        ])) as [number, number];
      } catch (err: any) {
        if (String(err?.message ?? "").includes("NOSCRIPT")) {
          res = (await client.sendCommand([
            "EVAL",
            CONSUME_PRIVACY_LUA,
            "2",
            zset,
            seq,
            String(maxPerHour),
            String(HOUR_WINDOW_MS),
          ])) as [number, number];
        } else {
          throw err;
        }
      }
      const allowed = Number(res[0]) === 1;
      const used = Number(res[1]);
      if (!allowed) {
        return { allowed: false, table: tbl, used, limit: maxPerHour };
      }
      if (used > maxUsed) maxUsed = used;
    }

    return { allowed: true, used: maxUsed, limit: maxPerHour };
  }

  public async reset(): Promise<void> {
    // Redis keys expire automatically within 1 hour.
  }

  public async close(): Promise<void> {
    if (this.client) {
      try {
        await this.client.quit?.();
      } catch {
        this.client.destroy?.();
      }
      this.client = null;
    }
  }
}
