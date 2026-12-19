import crypto from "node:crypto";
import { ChargeJournal } from "./charge-journal.js";
import { RedisRateLimitStore } from "./redis-rate-limit-store.js";
import { delivery } from "./delivery.js";
import { existsSync } from "node:fs";
import path from "node:path";
import type { RowCharge } from "./rate-limit-store.js";
import { UserRole } from "../types.js";
import { MetricsRegistry, metricsRegistry } from "../observability/metrics.js";
import {
  DEFAULT_WINDOWS,
  MemoryRateLimitStore,
  RateLimitStore,
  StoreConsumeResult,
  WindowSettings,
} from "./rate-limit-store.js";

export class RateLimitExceededError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RateLimitExceededError";
  }
}

export interface RateLimitTierConfig {
  maxQueriesPerMinute: number;
  maxRowsPerHour: number;
}

export const DEFAULT_RATE_LIMITS: Record<UserRole, RateLimitTierConfig> = {
  unauthenticated: {
    maxQueriesPerMinute: 0,
    maxRowsPerHour: 0,
  },
  public_viewer: {
    maxQueriesPerMinute: 30,
    maxRowsPerHour: 2000,
  },
  analyst: {
    maxQueriesPerMinute: 60,
    maxRowsPerHour: 10000,
  },
  admin: {
    maxQueriesPerMinute: 120,
    maxRowsPerHour: 50000,
  },
};

export const DEFAULT_VALIDATION_RATE_LIMITS: Record<
  UserRole,
  RateLimitTierConfig
> = {
  unauthenticated: {
    maxQueriesPerMinute: 0,
    maxRowsPerHour: 0,
  },
  public_viewer: {
    maxQueriesPerMinute: 60,
    maxRowsPerHour: 100000,
  },
  analyst: {
    maxQueriesPerMinute: 120,
    maxRowsPerHour: 100000,
  },
  admin: {
    maxQueriesPerMinute: 240,
    maxRowsPerHour: 100000,
  },
};

/** Outcome of a rate-limit check. A denial always carries a reason and code. */
export type RateLimitDecision =
  | { allowed: true; remainingQueries: number; remainingRows: number }
  | {
      allowed: false;
      reason: string;
      code: "QUERY_RATE" | "ROW_BUDGET" | "NO_ALLOWANCE" | "STORE_UNAVAILABLE";
    };

export interface RateLimiterOptions {
  /** Where counters live. Defaults to a per-process memory store. */
  store?: RateLimitStore;
  /** Separates independent limiters sharing one store (e.g. "query", "validation"). */
  namespace?: string;
  /**
   * Secret for hashing principals into store keys. Defaults to
   * MCP_SECURE_DB_REDIS_KEY_SECRET; without one, keys use plain SHA-256.
   */
  keySecret?: string;
  /** Upper bound for one store operation; a slower store counts as unavailable. */
  commandTimeoutSeconds?: number;
  /** Window lengths for the default memory store. */
  windows?: WindowSettings;
  /** Memory bound for the default memory store. */
  maxTrackedPrincipals?: number;
  metrics?: MetricsRegistry;
}

const STORE_ERRORS_METRIC = "mcp_secure_db_rate_limit_store_errors_total";
const STORE_ERRORS_HELP = "Rate-limit store operations that failed or timed out (calls were denied).";

class StoreTimeoutError extends Error {}

function withTimeout<T>(promise: Promise<T>, seconds: number): Promise<T> {
  if (!(seconds > 0)) return promise;
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(
      () => reject(new StoreTimeoutError(`rate-limit store did not answer within ${seconds}s`)),
      seconds * 1000
    );
    timer.unref?.();
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

/**
 * Per-principal query rate (sliding window) and row budget (fixed window).
 *
 * All checks are async because the store may be remote. Callers MUST await
 * `acquire()`: a pending Promise is truthy, so reading `.allowed` from an
 * un-awaited result would let every call through. If the store fails or times
 * out, the call is denied (fail closed) and counted in
 * `mcp_secure_db_rate_limit_store_errors_total`.
 */
export class RateLimiter {
  private readonly limits: Record<UserRole, RateLimitTierConfig>;
  private readonly store: RateLimitStore;
  private journal?: ChargeJournal;
  private openRefundJournal?: () => ChargeJournal;
  private readonly namespace: string;
  private readonly keySecret?: string;
  private readonly commandTimeoutSeconds: number;
  private readonly metrics: MetricsRegistry;

  constructor(
    limits: Record<UserRole, RateLimitTierConfig> = DEFAULT_RATE_LIMITS,
    options: RateLimiterOptions = {}
  ) {
    this.limits = limits;
    this.store =
      options.store ??
      new MemoryRateLimitStore(options.windows ?? DEFAULT_WINDOWS, options.maxTrackedPrincipals);
    this.namespace = options.namespace ?? "query";
    this.keySecret =
      options.keySecret ?? (process.env.MCP_SECURE_DB_REDIS_KEY_SECRET?.trim() || undefined);
    this.commandTimeoutSeconds =
      options.commandTimeoutSeconds ?? (this.store.kind === "memory" ? 0 : 1);
    this.metrics = options.metrics ?? metricsRegistry;
  }

  get storeKind(): RateLimitStore["kind"] {
    return this.store.kind;
  }

  /** Store key for a principal: namespaced and hashed (raw identities never reach the store). */
  keyFor(principal: string): string {
    const digest = this.keySecret
      ? crypto.createHmac("sha256", this.keySecret).update(principal, "utf8").digest("hex")
      : crypto.createHash("sha256").update(principal, "utf8").digest("hex");
    return `${this.namespace}:${digest.slice(0, 32)}`;
  }

  private tierFor(role: UserRole): RateLimitTierConfig {
    return Object.hasOwn(this.limits, role) ? this.limits[role] : this.limits.unauthenticated;
  }

  private storeFailed(op: string, err: unknown): void {
    this.metrics.incCounter(STORE_ERRORS_METRIC, STORE_ERRORS_HELP, { op });
    process.stderr.write(
      `[mcp-secure-db] rate-limit store ${op} failed: ${(err as Error)?.message ?? err}\n`
    );
  }

  /**
   * Checks the role's tier and, when allowed, consumes one query slot in the
   * same atomic store operation, so failed or timed-out queries still count.
   */
  async acquire(principal: string, role: UserRole, parent?: string): Promise<RateLimitDecision> {
    const tier = this.tierFor(role);
    if (tier.maxQueriesPerMinute === 0) {
      return {
        allowed: false,
        code: "NO_ALLOWANCE",
        reason: `Role '${role}' has no query execution allowance.`,
      };
    }
    let result: StoreConsumeResult;
    try {
      result = await withTimeout(
        this.store.consume(this.budgetKey(principal, parent), tier),
        this.commandTimeoutSeconds
      );
    } catch (err) {
      this.storeFailed("consume", err);
      return {
        allowed: false,
        code: "STORE_UNAVAILABLE",
        reason: "Rate-limit store unavailable; request denied (fail closed).",
      };
    }
    if (!result.allowed) {
      return result.code === "QUERY_RATE"
        ? {
            allowed: false,
            code: "QUERY_RATE",
            reason: `Rate limit exceeded for principal '${principal}': maximum ${tier.maxQueriesPerMinute} queries per minute.`,
          }
        : {
            allowed: false,
            code: "ROW_BUDGET",
            reason: `Row budget exceeded for principal '${principal}': consumed ${result.rowsUsed} of ${tier.maxRowsPerHour} rows per hour.`,
          };
    }
    return {
      allowed: true,
      remainingQueries: Math.max(0, tier.maxQueriesPerMinute - result.queriesUsed),
      remainingRows: Math.max(0, tier.maxRowsPerHour - result.rowsUsed),
    };
  }

  private budgetKey(principal: string, parent?: string) {
    return (parent ? this.keyFor(parent) + "/" : "") + this.keyFor(principal);
  }

  private async cancel(charge: RowCharge) {
    const outcome = await withTimeout(this.store.chargeIfFits!(charge, true), 0.5);
    if (outcome !== false) throw new Error("Accounting cancellation unconfirmed.");
  }

  private recoveryTimer?: NodeJS.Timeout;
  private recovering = false;

  private async recover(store: RedisRateLimitStore) {
    if (this.recovering) return;
    this.recovering = true;
    try {
      const entries = await withTimeout(store.intent("claim"), 1);
      if (Array.isArray(entries)) for (const entry of entries) {
        const charge = JSON.parse(entry) as RowCharge;
        await this.cancel(charge);
        await withTimeout(store.intent("remove", charge), 1);
      }
    } catch (error) {
      this.storeFailed("reconcile", error);
    } finally {
      this.recovering = false;
    }
  }

  startJournal(directory: string, namespace: string) {
    if (this.store.kind === "redis" && this.store.chargeIfFits) {
      const scope = crypto.createHash("sha256").update(namespace).digest("hex").slice(0, 16);
      const store = this.store;
      if (store instanceof RedisRateLimitStore) {
        this.openRefundJournal = () => this.journal ??=
          new ChargeJournal(charge => this.cancel(charge), directory, scope);
        this.recoveryTimer = setInterval(() => void this.recover(store), 2000);
        this.recoveryTimer.unref();
        if (!existsSync(path.join(directory, "usage-" + scope + ".db"))) return;
      }
      // Drain intents from the previous local journal during upgrades.
      this.journal = new ChargeJournal(charge => this.cancel(charge), directory, scope);
    }
  }

  stopJournal() {
    clearInterval(this.recoveryTimer);
    this.openRefundJournal = undefined;
    this.journal?.close();
    this.journal = undefined;
  }

  async chargeReleasedRows(principal: string, role: UserRole, rows: number,
    agent?: { principal: string; role: UserRole }, signal?: AbortSignal, count = () => {}) {
    if (rows === 0) return;
    if (!Number.isSafeInteger(rows) || rows < 0 || !this.store.chargeIfFits) {
      throw new Error("AccountingUnavailable: no atomic accounting store.");
    }
    const budgets = [{ key: this.keyFor(principal), limit: this.tierFor(role).maxRowsPerHour }];
    if (agent) budgets.push({ key: this.budgetKey(agent.principal, principal),
      limit: this.tierFor(agent.role).maxRowsPerHour });
    const charge = { id: crypto.randomUUID(), rows, budgets };
    const redis = this.store instanceof RedisRateLimitStore ? this.store : undefined;
    if (redis) {
      if (await withTimeout(redis.intent("prepare", charge), 0.5) !== 1) throw new Error("AccountingUnavailable");
    } else await this.journal?.prepare(charge);
    const release = async () => redis
      ? await withTimeout(redis.intent("release", charge), 0.5) === 1
      : !this.journal || await this.journal.release(charge.id);
    const refund = async () => {
      let persisted = false;
      if (redis && this.openRefundJournal) {
        try {
          this.openRefundJournal().recordRefund(charge);
          persisted = true;
        } catch (error) {
          // Keep trying Redis even if the local volume is full or unavailable.
          this.storeFailed("refund_journal", error);
        }
      }
      if (redis) await withTimeout(redis.intent("prepare", charge), 0.5);
      await this.cancel(charge);
      if (redis) {
        await withTimeout(redis.intent("remove", charge), 0.5);
        if (persisted) this.journal?.acknowledgeRefund(charge.id);
      } else await this.journal?.release(charge.id);
    };
    let result: boolean | undefined;
    for (let attempt = 0; attempt < 2 && !signal?.aborted; attempt++) {
      try {
        result = await withTimeout(this.store.chargeIfFits(charge), 0.5);
        if (typeof result === "boolean") break;
      } catch (err) {
        this.storeFailed("charge", err);
      }
    }
    if (result === false) {
      await release();
      throw new Error("RowBudgetExceeded: full result exceeds remaining allowance.");
    }
    const confirmed = result === true && !signal?.aborted && await release().catch(error => {
      this.storeFailed("release", error);
      return false;
    });
    if (!confirmed || signal?.aborted) {
      try {
        await refund();
      } catch (err) {
        this.storeFailed("cancel", err);
      }
      throw new Error("AccountingUnavailable: delivery was withheld.");
    }
    const scope = delivery.getStore();
    if (scope) await scope.register(refund, count);
    else count();
  }

  /** Legacy counter API for callers without a response. Gateway deliveries use chargeReleasedRows. */
  async recordRows(principal: string, count: number): Promise<void> {
    if (!(count > 0)) return;
    try {
      await withTimeout(
        this.store.addRows(this.keyFor(principal), count),
        this.commandTimeoutSeconds
      );
    } catch (err) {
      this.storeFailed("add_rows", err);
    }
  }

  async ping(): Promise<boolean> {
    try {
      return await withTimeout(this.store.ping(), this.commandTimeoutSeconds || 1);
    } catch {
      return false;
    }
  }

  /** Keys tracked by the memory store; -1 for remote stores. */
  getTrackedPrincipalCount(): number {
    return this.store instanceof MemoryRateLimitStore ? this.store.trackedKeys : -1;
  }

  async reset(principal?: string): Promise<void> {
    await this.store.reset(principal === undefined ? undefined : this.keyFor(principal));
  }

  async close(): Promise<void> {
    this.stopJournal();
    await this.store.close();
  }
}

export const defaultRateLimiter = new RateLimiter();
export const validationRateLimiter = new RateLimiter(DEFAULT_VALIDATION_RATE_LIMITS, {
  namespace: "validation",
});
