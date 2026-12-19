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

export interface RowCharge {
  id: string;
  rows: number;
  budgets: { key: string; limit: number }[];
}

export interface RateLimitStore {
  /** All budgets change together. A cancellation also fences late arrivals. */
  chargeIfFits?(charge: RowCharge, cancel?: boolean): Promise<boolean>;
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
    if (this.states.size < this.maxTrackedKeys) return;
    const cutoff = now - this.queryWindowMs;
    for (const [key, st] of this.states) {
      const idle =
        st.queryTimestamps.length === 0 ||
        st.queryTimestamps[st.queryTimestamps.length - 1] <= cutoff;
      if (idle && now - st.windowStart > this.rowWindowMs) this.states.delete(key);
    }
    if (this.states.size >= this.maxTrackedKeys) throw new Error("Active rate-limit capacity reached.");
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

  private receipts = new Map<string, {
    signature: string; allowed: boolean; starts: number[]; expires: number;
  }>();

  async chargeIfFits(charge: RowCharge, cancel = false): Promise<boolean> {
    const { id, rows, budgets } = charge;
    const signature = JSON.stringify([rows, budgets]);
    const now = this.now();
    for (const [key, item] of this.receipts) {
      if (item.expires > now) break;
      this.receipts.delete(key);
    }
    const prior = this.receipts.get(id);
    if (prior) {
      if (prior.signature !== signature) throw new Error("Delivery ID conflict");
      if (cancel && prior.allowed) {
        budgets.forEach(({ key }, i) => {
          const state = this.states.get(key);
          if (state && state.windowStart === prior.starts[i]) state.rowsConsumed -= rows;
        });
        prior.allowed = false;
      }
      return prior.allowed;
    }
    const states = budgets.map(b => this.state(b.key, now));
    const allowed = !cancel && states.every((s, i) => s.rowsConsumed + rows <= budgets[i].limit);
    if (allowed) for (const s of states) s.rowsConsumed += rows;
    this.receipts.set(id, { signature, allowed, starts: states.map(s => s.windowStart),
      expires: now + this.rowWindowMs + 60_000 });
    return allowed;
  }

  async ping(): Promise<boolean> {
    return true;
  }

  async reset(key?: string): Promise<void> {
    if (key) this.states.delete(key);
    else { this.states.clear(); this.receipts.clear(); }
  }

  async close(): Promise<void> {
    this.receipts.clear();
    this.states.clear();
  }

  /** Number of keys currently tracked (memory bound checks). */
  get trackedKeys(): number {
    return this.states.size;
  }
}
