/**
 * Storage backends for per-principal rate limits and row budgets.
 *
 * The in-memory store keeps limits per process. The Redis store
 * (`redis-rate-limit-store.ts`) shares them across every gateway replica.
 */

export interface RateLimitTier {
  maxQueriesPerMinute: number;
  maxRowsPerHour: number;
}

/** Raw store outcome for one consume attempt. */
export type StoreConsumeResult =
  | { allowed: true; queriesUsed: number; rowsUsed: number }
  | { allowed: false; code: "QUERY_RATE" | "ROW_BUDGET"; queriesUsed: number; rowsUsed: number };

export interface RateLimitStore {
  readonly kind: "memory" | "redis";
  /**
   * Atomically checks the query window and row budget for `key` and, when both
   * allow it, records one query. Rejects (throws) when the store is unavailable.
   */
  consume(key: string, tier: RateLimitTier): Promise<StoreConsumeResult>;
  /** Adds returned rows to the key's row budget. */
  addRows(key: string, rows: number): Promise<void>;
  /** True when the store can serve requests. */
  ping(): Promise<boolean>;
  /** Clears one key (or everything). Intended for tests and operators. */
  reset(key?: string): Promise<void>;
  close(): Promise<void>;
}

export interface WindowSettings {
  /** Sliding window for the query rate. */
  queryWindowSeconds: number;
  /** Fixed window for the row budget. */
  rowWindowSeconds: number;
}

export const DEFAULT_WINDOWS: WindowSettings = {
  queryWindowSeconds: 60,
  rowWindowSeconds: 3600,
};

interface PrincipalState {
  queryTimestamps: number[];
  rowsConsumed: number;
  windowStart: number;
  lastSeen: number;
}

/**
 * Per-process store: a sliding window of query timestamps plus a fixed-window
 * row counter per key, with bounded memory (idle keys are evicted first, then
 * least recently seen).
 */
export class MemoryRateLimitStore implements RateLimitStore {
  readonly kind = "memory" as const;
  private states = new Map<string, PrincipalState>();
  private readonly queryWindowMs: number;
  private readonly rowWindowMs: number;

  constructor(
    windows: WindowSettings = DEFAULT_WINDOWS,
    private readonly maxTrackedKeys = 10_000,
    private readonly now: () => number = Date.now
  ) {
    this.queryWindowMs = windows.queryWindowSeconds * 1000;
    this.rowWindowMs = windows.rowWindowSeconds * 1000;
  }

  private evict(now: number): void {
    if (this.states.size <= this.maxTrackedKeys) return;
    const cutoff = now - this.queryWindowMs;
    for (const [key, st] of this.states) {
      const idle =
        st.queryTimestamps.length === 0 ||
        st.queryTimestamps[st.queryTimestamps.length - 1] <= cutoff;
      if (idle && now - st.windowStart > this.rowWindowMs) this.states.delete(key);
    }
    if (this.states.size > this.maxTrackedKeys) {
      const oldest = [...this.states.entries()].sort((a, b) => a[1].lastSeen - b[1].lastSeen);
      for (let i = 0; i < this.states.size - this.maxTrackedKeys; i++) {
        this.states.delete(oldest[i][0]);
      }
    }
  }

  private state(key: string, now: number): PrincipalState {
    let st = this.states.get(key);
    if (!st) {
      this.evict(now);
      st = { queryTimestamps: [], rowsConsumed: 0, windowStart: now, lastSeen: now };
      this.states.set(key, st);
    }
    st.lastSeen = now;
    st.queryTimestamps = st.queryTimestamps.filter((ts) => ts > now - this.queryWindowMs);
    if (now - st.windowStart > this.rowWindowMs) {
      st.rowsConsumed = 0;
      st.windowStart = now;
    }
    return st;
  }

  async consume(key: string, tier: RateLimitTier): Promise<StoreConsumeResult> {
    const now = this.now();
    const st = this.state(key, now);
    const queriesUsed = st.queryTimestamps.length;
    if (queriesUsed >= tier.maxQueriesPerMinute) {
      return { allowed: false, code: "QUERY_RATE", queriesUsed, rowsUsed: st.rowsConsumed };
    }
    if (st.rowsConsumed >= tier.maxRowsPerHour) {
      return { allowed: false, code: "ROW_BUDGET", queriesUsed, rowsUsed: st.rowsConsumed };
    }
    st.queryTimestamps.push(now);
    return { allowed: true, queriesUsed: queriesUsed + 1, rowsUsed: st.rowsConsumed };
  }

  async addRows(key: string, rows: number): Promise<void> {
    this.state(key, this.now()).rowsConsumed += Math.max(0, Math.trunc(rows));
  }

  async ping(): Promise<boolean> {
    return true;
  }

  async reset(key?: string): Promise<void> {
    if (key) this.states.delete(key);
    else this.states.clear();
  }

  async close(): Promise<void> {
    this.states.clear();
  }

  /** Number of keys currently tracked (memory bound checks). */
  get trackedKeys(): number {
    return this.states.size;
  }
}
