/**
 * Shared behaviour every RateLimitStore must have. Run against the memory store
 * in unit tests and against Redis in the integration suite.
 */
import { describe, it, expect, beforeEach, afterAll } from "vitest";
import { RateLimiter } from "../src/security/rate-limiter.js";
import type { RateLimitStore } from "../src/security/rate-limit-store.js";

const TIERS = {
  unauthenticated: { maxQueriesPerMinute: 0, maxRowsPerHour: 0 },
  public_viewer: { maxQueriesPerMinute: 2, maxRowsPerHour: 50 },
  analyst: { maxQueriesPerMinute: 5, maxRowsPerHour: 200 },
  admin: { maxQueriesPerMinute: 50, maxRowsPerHour: 100000 },
};

export function describeStoreContract(
  name: string,
  makeStore: () => RateLimitStore | Promise<RateLimitStore>
): void {
  describe(`RateLimitStore contract: ${name}`, () => {
    let store: RateLimitStore;
    let limiter: RateLimiter;
    const ns = `contract_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;

    beforeEach(async () => {
      store ??= await makeStore();
      limiter = new RateLimiter(TIERS, { store, namespace: ns });
      await limiter.reset();
    });

    afterAll(async () => {
      await store?.close();
    });

    it("charges both budgets or neither and deduplicates lost replies", async () => {
      const user = limiter.keyFor("person");
      const agent = user + "/" + limiter.keyFor("agent");
      const c = { id: "delivery", rows: 4, budgets: [{ key: user, limit: 5 }, { key: agent, limit: 4 }] };
      expect(await store.chargeIfFits!(c)).toBe(true);
      expect(await store.chargeIfFits!(c)).toBe(true);
      expect(await store.chargeIfFits!({ ...c, id: "next", rows: 1 })).toBe(false);
      expect(await store.chargeIfFits!({ ...c, id: "last", budgets: c.budgets.slice(0, 1), rows: 1 })).toBe(true);
      expect(await store.chargeIfFits!(c, true)).toBe(false);
      expect(await store.chargeIfFits!(c, true)).toBe(false);
      expect(await store.chargeIfFits!(c)).toBe(false);
      expect(await store.chargeIfFits!({ ...c, id: "replacement" })).toBe(true);
    });

    it("denies a role with no allowance without touching the store", async () => {
      const res = await limiter.acquire("anon", "unauthenticated");
      expect(res.allowed).toBe(false);
      if (!res.allowed) expect(res.code).toBe("NO_ALLOWANCE");
    });

    it("allows exactly the tier's queries per window, then denies", async () => {
      const results = [];
      for (let i = 0; i < 6; i++) results.push(await limiter.acquire("agent-1", "analyst"));
      expect(results.map((r) => r.allowed)).toEqual([true, true, true, true, true, false]);
      const last = results[5];
      if (!last.allowed) {
        expect(last.code).toBe("QUERY_RATE");
        expect(last.reason).toContain("Rate limit exceeded");
      }
      const first = results[0];
      if (first.allowed) expect(first.remainingQueries).toBe(4);
    });

    it("keeps principals and namespaces independent", async () => {
      for (let i = 0; i < 5; i++) await limiter.acquire("agent-a", "analyst");
      expect((await limiter.acquire("agent-a", "analyst")).allowed).toBe(false);
      expect((await limiter.acquire("agent-b", "analyst")).allowed).toBe(true);
      const other = new RateLimiter(TIERS, { store, namespace: `${ns}_other` });
      expect((await other.acquire("agent-a", "analyst")).allowed).toBe(true);
      await other.reset();
    });

    it("enforces the row budget", async () => {
      expect((await limiter.acquire("viewer-1", "public_viewer")).allowed).toBe(true);
      await limiter.recordRows("viewer-1", 40);
      const ok = await limiter.acquire("viewer-1", "public_viewer");
      expect(ok.allowed).toBe(true);
      if (ok.allowed) expect(ok.remainingRows).toBe(10);
      await limiter.recordRows("viewer-1", 15);
      await limiter.reset("viewer-1-unrelated");
      const denied = await limiter.acquire("viewer-1", "public_viewer");
      expect(denied.allowed).toBe(false);
    });

    it("never allows more than the limit under concurrent calls", async () => {
      const results = await Promise.all(
        Array.from({ length: 200 }, () => limiter.acquire("burst", "admin"))
      );
      expect(results.filter((r) => r.allowed).length).toBe(50);
    });

    it("reset clears a principal", async () => {
      for (let i = 0; i < 5; i++) await limiter.acquire("agent-r", "analyst");
      expect((await limiter.acquire("agent-r", "analyst")).allowed).toBe(false);
      await limiter.reset("agent-r");
      expect((await limiter.acquire("agent-r", "analyst")).allowed).toBe(true);
    });

    it("answers ping", async () => {
      expect(await limiter.ping()).toBe(true);
    });
  });
}
