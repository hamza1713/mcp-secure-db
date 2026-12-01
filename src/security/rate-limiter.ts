import crypto from "node:crypto";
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
  async acquire(principal: string, role: UserRole): Promise<RateLimitDecision> {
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
        this.store.consume(this.keyFor(principal), tier),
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

  /**
   * Charges returned rows to the principal's budget. The budget is checked
   * before a query runs, so one query may overshoot it by up to its row cap.
   */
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
    await this.store.close();
  }
}

export const defaultRateLimiter = new RateLimiter();
export const validationRateLimiter = new RateLimiter(DEFAULT_VALIDATION_RATE_LIMITS, {
  namespace: "validation",
});
