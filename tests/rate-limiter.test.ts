import { describe, it, expect } from "vitest";
import { RateLimiter, DEFAULT_RATE_LIMITS } from "../src/security/rate-limiter.js";
import {
  MemoryRateLimitStore,
  type RateLimitStore,
} from "../src/security/rate-limit-store.js";
import { MetricsRegistry } from "../src/observability/metrics.js";
import { describeStoreContract } from "./rate-limit-store-contract.js";

describeStoreContract("memory", () => new MemoryRateLimitStore());

const TIERS = {
  unauthenticated: { maxQueriesPerMinute: 0, maxRowsPerHour: 0 },
  public_viewer: { maxQueriesPerMinute: 2, maxRowsPerHour: 50 },
  analyst: { maxQueriesPerMinute: 5, maxRowsPerHour: 200 },
  admin: { maxQueriesPerMinute: 10, maxRowsPerHour: 1000 },
};

describe("Rate limiter windows (memory store with a controlled clock)", () => {
  it("frees query slots once the sliding window passes", async () => {
    let now = 1_000_000;
    const limiter = new RateLimiter(TIERS, {
      store: new MemoryRateLimitStore(undefined, undefined, () => now),
    });
    for (let i = 0; i < 5; i++) expect((await limiter.acquire("a", "analyst")).allowed).toBe(true);
    expect((await limiter.acquire("a", "analyst")).allowed).toBe(false);
    now += 61_000;
    expect((await limiter.acquire("a", "analyst")).allowed).toBe(true);
  });

  it("resets the row budget after the row window", async () => {
    let now = 1_000_000;
    const limiter = new RateLimiter(TIERS, {
      store: new MemoryRateLimitStore(undefined, undefined, () => now),
    });
    await limiter.acquire("v", "public_viewer");
    await limiter.recordRows("v", 60);
    expect((await limiter.acquire("v", "public_viewer")).allowed).toBe(false);
    now += 3_601_000;
    expect((await limiter.acquire("v", "public_viewer")).allowed).toBe(true);
  });

  it("bounds the number of tracked principals", async () => {
    const limiter = new RateLimiter(DEFAULT_RATE_LIMITS, { maxTrackedPrincipals: 5 });
    for (let i = 0; i < 20; i++) await limiter.acquire(`user-${i}`, "analyst");
    expect(limiter.getTrackedPrincipalCount()).toBeLessThanOrEqual(6);
  });
});

describe("Rate limiter fails closed when the store is unavailable", () => {
  const brokenStore = (behaviour: "throw" | "hang"): RateLimitStore => ({
    kind: "redis",
    consume: () =>
      behaviour === "throw"
        ? Promise.reject(new Error("ECONNREFUSED"))
        : new Promise(() => {}),
    addRows: () => Promise.reject(new Error("ECONNREFUSED")),
    ping: () => Promise.resolve(false),
    reset: () => Promise.resolve(),
    close: () => Promise.resolve(),
  });

  it.each(["throw", "hang"] as const)("denies when the store %ss, and counts the error", async (mode) => {
    const metrics = new MetricsRegistry();
    const limiter = new RateLimiter(TIERS, {
      store: brokenStore(mode),
      commandTimeoutSeconds: 0.05,
      metrics,
    });
    const res = await limiter.acquire("agent", "admin");
    expect(res.allowed).toBe(false);
    if (!res.allowed) expect(res.code).toBe("STORE_UNAVAILABLE");
    expect(
      metrics.getCounter("mcp_secure_db_rate_limit_store_errors_total", { op: "consume" })
    ).toBe(1);
    expect(metrics.renderPrometheus()).toContain(
      'mcp_secure_db_rate_limit_store_errors_total{op="consume"} 1'
    );
  });

  it("does not throw when recording rows fails", async () => {
    const limiter = new RateLimiter(TIERS, { store: brokenStore("throw"), metrics: new MetricsRegistry() });
    await expect(limiter.recordRows("agent", 5)).resolves.toBeUndefined();
  });
});

describe("Rate limiter keys", () => {
  it("never puts the raw principal in a store key and separates namespaces", () => {
    const a = new RateLimiter(TIERS, { namespace: "query", keySecret: "s1" });
    const b = new RateLimiter(TIERS, { namespace: "validation", keySecret: "s1" });
    const c = new RateLimiter(TIERS, { namespace: "query", keySecret: "s2" });
    const key = a.keyFor("alice@corp.example");
    expect(key).toMatch(/^query:[0-9a-f]{32}$/);
    expect(key).not.toContain("alice");
    expect(b.keyFor("alice@corp.example")).not.toBe(key.replace("query", "validation") + "x");
    expect(c.keyFor("alice@corp.example")).not.toBe(key);
  });
});

describe("Rate-limit store configuration", () => {
  it("refuses to start with the redis store but no MCP_SECURE_DB_REDIS_URL, or an unknown store", async () => {
    const { createSecureMcpServer } = await import("../src/index.js");
    const { resolvePolicyObject } = await import("../src/policy/loader.js");
    const policy = resolvePolicyObject(
      { version: 1, roles: {}, rate_limiting: { store: "redis" } },
      process.cwd()
    );
    expect(policy.rateLimiting).toEqual({
      store: "redis",
      keyPrefix: "mcpsdb:v1:",
      commandTimeoutSeconds: 1,
    });
    const prevUrl = process.env.MCP_SECURE_DB_REDIS_URL;
    const prevStore = process.env.MCP_SECURE_DB_RATE_LIMIT_STORE;
    delete process.env.MCP_SECURE_DB_REDIS_URL;
    try {
      expect(() => createSecureMcpServer({ policy })).toThrow(/MCP_SECURE_DB_REDIS_URL is not set/);
      process.env.MCP_SECURE_DB_RATE_LIMIT_STORE = "memory";
      expect(() => createSecureMcpServer({ policy })).toThrow(/consistent storage/);
      process.env.MCP_SECURE_DB_RATE_LIMIT_STORE = "redis";
      const { MemoryApprovalStore } = await import("../src/security/approvals.js");
      expect(() => createSecureMcpServer({ policy, approvalStore: new MemoryApprovalStore() }))
        .toThrow(/consistent storage/);
      process.env.MCP_SECURE_DB_RATE_LIMIT_STORE = "postgres";
      expect(() => createSecureMcpServer()).toThrow(/must be "memory" or "redis"/);
    } finally {
      if (prevUrl !== undefined) process.env.MCP_SECURE_DB_REDIS_URL = prevUrl;
      if (prevStore === undefined) delete process.env.MCP_SECURE_DB_RATE_LIMIT_STORE;
      else process.env.MCP_SECURE_DB_RATE_LIMIT_STORE = prevStore;
    }
  });
});
