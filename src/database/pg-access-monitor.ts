import type pg from "pg";
import type { ResolvedPolicy } from "../policy/loader.js";
import { inspectAccess, queryRoles } from "./pg-access-catalog.js";
import { compareAccess } from "./pg-access-diff.js";

export type AccessState = "verified" | "restricted" | "blocked";

// Every replica checks the authoritative database directly. Never authorize
// from a cached healthy verdict or from another replica's observation.
export class PgAccessMonitor {
  state: AccessState = "blocked";
  private queue = Promise.resolve();
  private waiting?: Promise<{ state: AccessState; blocked: Set<string> }>;
  private last = "";
  private timer?: ReturnType<typeof setInterval>;
  constructor(private pool: pg.Pool, private policy: ResolvedPolicy,
    private notify: (state: AccessState, count: number) => void) {}

  start() {
    this.timer ??= setInterval(() => void this.check(), 30_000);
    this.timer.unref();
  }
  stop() { clearInterval(this.timer); }

  async check(role?: string) {
    const { state, blocked } = await (this.waiting ??= this.schedule());
    if (role !== undefined && (state === "blocked" || blocked.has(role) || !queryRoles(this.policy).has(role))) {
      throw new Error("PostgresAccessBlocked: access verification failed.");
    }
    return state;
  }

  private schedule() {
    const verdict = this.queue.then(async () => {
      // Seal the batch before taking the snapshot. Calls arriving during the
      // read must wait for the next transaction, including release checks.
      this.waiting = undefined;
      const blocked = new Set<string>();
      let state: AccessState = "blocked";
      try {
        const client = await this.pool.connect();
        try {
          const snapshot = await inspectAccess(client, this.policy, false);
          const result = compareAccess(this.policy, snapshot);
          if (!result.conflicts.length) {
            for (const name of result.changed) blocked.add(name);
            state = !blocked.size ? "verified" :
              blocked.size >= queryRoles(this.policy).size ? "blocked" : "restricted";
          }
        } finally {
          client.release();
        }
      } catch {
        state = "blocked";
      }
      const key = state + [...blocked].sort().join(",");
      this.state = state;
      if (this.last !== key) {
        this.last = key;
        this.notify(state, blocked.size);
      }
      return { state, blocked };
    });
    this.queue = verdict.then(() => {}, () => {});
    return verdict;
  }
}
