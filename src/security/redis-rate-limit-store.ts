/**
 * Redis-backed rate-limit store shared by every gateway replica.
 *
 * Each consume runs one Lua script, so the window check and the slot update
 * are atomic across replicas, and the script reads Redis's own clock (TIME) so
 * replicas with skewed clocks still agree. Keys for one principal share a hash
 * tag (`{...}`), keeping them on one slot in Redis Cluster.
 *
 * `@redis/client` is loaded on first use, so deployments using the memory store
 * never load it.
 */
import crypto from "node:crypto";
import type {
  RateLimitStore,
  RowCharge,
  RateLimitTier,
  StoreConsumeResult,
  WindowSettings,
} from "./rate-limit-store.js";
import { DEFAULT_WINDOWS } from "./rate-limit-store.js";

// KEYS: 1 = query window (sorted set), 2 = row counter, 3 = member sequence
// ARGV: 1 = max queries, 2 = max rows, 3 = query window ms
// Returns {allowed (1/0), code (0 ok, 1 query rate, 2 row budget), queries used, rows used}
const CONSUME_SCRIPT = `
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local window = tonumber(ARGV[3])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - window)
local used = redis.call('ZCARD', KEYS[1])
local rows = tonumber(redis.call('GET', KEYS[2]) or '0')
if used >= tonumber(ARGV[1]) then return {0, 1, used, rows} end
if rows >= tonumber(ARGV[2]) then return {0, 2, used, rows} end
local seq = redis.call('INCR', KEYS[3])
redis.call('ZADD', KEYS[1], now, now .. '-' .. seq)
redis.call('PEXPIRE', KEYS[1], window)
redis.call('PEXPIRE', KEYS[3], window)
return {1, 0, used + 1, rows}
`;

// KEYS: 1 = row counter. ARGV: 1 = rows to add, 2 = row window ms.
// The row window is fixed: it starts with the first rows recorded.
const ADD_ROWS_SCRIPT = `
local total = redis.call('INCRBY', KEYS[1], ARGV[1])
if redis.call('PTTL', KEYS[1]) < 0 then redis.call('PEXPIRE', KEYS[1], ARGV[2]) end
return total
`;

/** Pause before retrying a failed initial connection, so an outage does not trigger a connection storm. */
const CONNECT_RETRY_BACKOFF_MS = 1000;

let redisModule: Promise<typeof import("@redis/client")> | null = null;
/** Loads @redis/client once per process. */
function loadRedisModule(): Promise<typeof import("@redis/client")> {
  redisModule ??= import("@redis/client");
  return redisModule;
}

const sha1 = (s: string) => crypto.createHash("sha1").update(s, "utf8").digest("hex");
// KEYS are one user's counters, optional agent counter and a delivery receipt.
// Match each counter's original absolute expiration before compensating it.
const CHARGE_SCRIPT = `
local receipt = KEYS[#KEYS]
local prior = redis.call('GET', receipt)
local cancel = ARGV[1] == 'cancel'
local ttl = tonumber(ARGV[2])
local rows = tonumber(ARGV[3])
local signature = ARGV[4]
local totals = {}
local ends = {}
local allowed = 1
for i=1,#KEYS-1 do
  totals[i] = tonumber(redis.call('GET', KEYS[i]) or '0')
  ends[i] = redis.call('PEXPIRETIME', KEYS[i])
  if totals[i] + rows > tonumber(ARGV[4+i]) then allowed = 0 end
end
if prior then
  local value = cjson.decode(prior)
  if value.signature ~= signature then return redis.error_reply('Delivery ID conflict') end
  if not cancel or value.allowed == 0 then return value.allowed end
  for i=1,#KEYS-1 do
    if ends[i] == value.ends[i] and totals[i] >= rows then redis.call('DECRBY', KEYS[i], rows) end
  end
end
if cancel then allowed = 0 end
if allowed == 1 then
  for i=1,#KEYS-1 do
    redis.call('INCRBY', KEYS[i], rows)
    if ends[i] < 0 then redis.call('PEXPIRE', KEYS[i], ttl) end
    ends[i] = redis.call('PEXPIRETIME', KEYS[i])
  end
end
redis.call('SET', receipt, cjson.encode({signature=signature,allowed=allowed,ends=ends}), 'PX', ttl+60000)
return allowed
`;
const CHARGE_SHA = sha1(CHARGE_SCRIPT);
const CONSUME_SHA = sha1(CONSUME_SCRIPT);
const ADD_ROWS_SHA = sha1(ADD_ROWS_SCRIPT);

export interface RedisRateLimitStoreOptions {
  /** Redis URL, e.g. rediss://user:pass@host:6380/0. Never logged. */
  url: string;
  /** Prefix for every key (default "mcpsdb:v1:"). */
  keyPrefix?: string;
  windows?: WindowSettings;
  connectTimeoutSeconds?: number;
}

type MinimalRedisClient = {
  connect(): Promise<unknown>;
  sendCommand<T = unknown>(args: ReadonlyArray<string>): Promise<T>;
  close?: () => Promise<unknown>;
  quit?: () => Promise<unknown>;
  destroy?: () => void;
  isReady: boolean;
  on(event: "error", cb: (err: Error) => void): unknown;
};

export class RedisRateLimitStore implements RateLimitStore {
  readonly kind = "redis" as const;
  private client: MinimalRedisClient | null = null;
  private connecting: Promise<void> | null = null;
  private lastConnectFailureAt = 0;
  private clientCount = 0;
  private readonly prefix: string;
  private readonly queryWindowMs: number;
  private readonly rowWindowMs: number;

  constructor(private readonly options: RedisRateLimitStoreOptions) {
    if (!/^rediss?:\/\//.test(options.url)) {
      throw new Error("RedisRateLimitStore: url must start with redis:// or rediss://");
    }
    this.prefix = options.keyPrefix ?? "mcpsdb:v1:";
    const windows = options.windows ?? DEFAULT_WINDOWS;
    this.queryWindowMs = Math.round(windows.queryWindowSeconds * 1000);
    this.rowWindowMs = Math.round(windows.rowWindowSeconds * 1000);
  }

  /**
   * Returns the store's single client, creating it on first use. The client is
   * never replaced while it exists: when the connection drops, node-redis
   * reconnects on its own and commands fail fast meanwhile (offline queue off),
   * so the limiter denies calls instead of piling up new clients. Creating a
   * client per call under load was a measured CPU and connection leak.
   */
  private async getClient(): Promise<MinimalRedisClient> {
    if (this.client) {
      if (this.connecting) await this.connecting;
      return this.client;
    }
    if (Date.now() - this.lastConnectFailureAt < CONNECT_RETRY_BACKOFF_MS) {
      throw new Error("Redis unavailable (recent connection failure; retrying shortly)");
    }
    const { createClient } = await loadRedisModule();
    if (this.client) return this.getClient(); // another caller won the race
    const client = createClient({
      url: this.options.url,
      // Fail fast while disconnected instead of queueing (the limiter then fails closed).
      disableOfflineQueue: true,
      socket: {
        connectTimeout: Math.round((this.options.connectTimeoutSeconds ?? 2) * 1000),
        reconnectStrategy: (retries: number) => Math.min(100 * 2 ** retries, 2000),
      },
    }) as unknown as MinimalRedisClient;
    this.clientCount++;
    client.on("error", () => {
      // Errors surface through failed commands; avoid an unhandled 'error' crash.
    });
    this.client = client;
    this.connecting = client.connect().then(
      () => {
        this.connecting = null;
      },
      (err) => {
        this.connecting = null;
        this.client = null;
        this.lastConnectFailureAt = Date.now();
        client.destroy?.();
        throw err;
      }
    );
    await this.connecting;
    return client;
  }

  /** Number of clients this store has created (one in normal operation). */
  get clientsCreated(): number {
    return this.clientCount;
  }

  private keys(key: string) {
    // Hash tag keeps one principal's keys on a single cluster slot.
    const [user, agent] = key.split("/");
    const base = `${this.prefix}{${user}}${agent ? ":" + agent : ""}`;
    return { queries: `${base}:q`, rows: `${base}:r`, seq: `${base}:s` };
  }

  private async evalScript<T>(
    sha: string,
    script: string,
    keys: string[],
    args: Array<string | number>
  ): Promise<T> {
    const client = await this.getClient();
    const argv = [String(keys.length), ...keys, ...args.map(String)];
    try {
      return await client.sendCommand<T>(["EVALSHA", sha, ...argv]);
    } catch (err: any) {
      if (!String(err?.message ?? "").includes("NOSCRIPT")) throw err;
      return client.sendCommand<T>(["EVAL", script, ...argv]);
    }
  }

  async consume(key: string, tier: RateLimitTier): Promise<StoreConsumeResult> {
    const k = this.keys(key);
    const [allowed, code, queriesUsed, rowsUsed] = await this.evalScript<number[]>(
      CONSUME_SHA,
      CONSUME_SCRIPT,
      [k.queries, k.rows, k.seq],
      [tier.maxQueriesPerMinute, tier.maxRowsPerHour, this.queryWindowMs]
    );
    if (Number(allowed) === 1) {
      return { allowed: true, queriesUsed: Number(queriesUsed), rowsUsed: Number(rowsUsed) };
    }
    return {
      allowed: false,
      code: Number(code) === 1 ? "QUERY_RATE" : "ROW_BUDGET",
      queriesUsed: Number(queriesUsed),
      rowsUsed: Number(rowsUsed),
    };
  }

  async addRows(key: string, rows: number): Promise<void> {
    const n = Math.max(0, Math.trunc(rows));
    if (n === 0) return;
    await this.evalScript(ADD_ROWS_SHA, ADD_ROWS_SCRIPT, [this.keys(key).rows], [n, this.rowWindowMs]);
  }

  // A single server clock decides which intents a recovery worker may
  // claim. A claimed intent cannot subsequently authorize a release.
  async intent(action: "prepare" | "release" | "claim" | "remove", charge?: RowCharge) {
    const script = `
      local t = redis.call('TIME')
      local now = tonumber(t[1])*1000 + math.floor(tonumber(t[2])/1000)
      if ARGV[1] == 'prepare' then
        return redis.call('ZADD', KEYS[1], 'NX', now + 5000, ARGV[2])
      elseif ARGV[1] == 'claim' then
        local items = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', now, 'LIMIT', 0, 32)
        for _,item in ipairs(items) do redis.call('ZADD', KEYS[1], 0, item) end
        return items
      elseif ARGV[1] == 'release' then
        local deadline = tonumber(redis.call('ZSCORE', KEYS[1], ARGV[2]) or '0')
        if deadline <= now then return 0 end
      end
      return redis.call('ZREM', KEYS[1], ARGV[2])
    `;
    return this.evalScript<number | string[]>(sha1(script), script, [this.prefix + "delivery:intents"],
      [action, charge ? JSON.stringify(charge) : ""]);
  }

  async chargeIfFits(charge: RowCharge, cancel = false): Promise<boolean> {
    const { budgets, id, rows } = charge;
    const counters = budgets.map(b => this.keys(b.key).rows);
    const result = await this.evalScript<number>(CHARGE_SHA, CHARGE_SCRIPT,
      [...counters, counters[0] + ":receipt:" + id],
      [cancel ? "cancel" : "charge", this.rowWindowMs, rows,
        sha1(JSON.stringify([rows, budgets])), ...budgets.map(b => b.limit)]);
    if (result !== 0 && result !== 1) throw new Error("Invalid accounting reply");
    return result === 1;
  }

  async ping(): Promise<boolean> {
    try {
      const client = await this.getClient();
      // A read-only replica also answers PING. Exercise a bounded write instead.
      return (await client.sendCommand<string>(["SET", this.prefix + "ready", "1", "PX", "10000"])) === "OK";
    } catch {
      return false;
    }
  }

  async reset(key?: string): Promise<void> {
    const client = await this.getClient();
    if (key) {
      const k = this.keys(key);
      await client.sendCommand(["DEL", k.queries, k.rows, k.seq]);
      return;
    }
    // Remove every key under this store's prefix (SCAN, never KEYS).
    let cursor = "0";
    do {
      const [next, found] = await client.sendCommand<[string, string[]]>([
        "SCAN",
        cursor,
        "MATCH",
        `${this.prefix}*`,
        "COUNT",
        "500",
      ]);
      cursor = String(next);
      if (found.length > 0) await client.sendCommand(["DEL", ...found]);
    } while (cursor !== "0");
  }

  async close(): Promise<void> {
    const client = this.client;
    this.client = null;
    if (!client) return;
    if (this.connecting) {
      // Still connecting (e.g. Redis down): stop reconnect attempts.
      client.destroy?.();
      return;
    }
    try {
      if (client.close) await client.close();
      else if (client.quit) await client.quit();
    } catch {
      client.destroy?.();
    }
  }
}
