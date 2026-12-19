/**
 * Live Redis checks for the shared rate-limit store (needs REDIS_TEST_URL).
 */
import { describe, it, expect, afterAll } from "vitest";
import { RedisRateLimitStore } from "../../src/security/redis-rate-limit-store.js";
import { RateLimiter } from "../../src/security/rate-limiter.js";
import { MetricsRegistry } from "../../src/observability/metrics.js";
import { describeStoreContract } from "../rate-limit-store-contract.js";

const url = process.env.REDIS_TEST_URL;
// In CI the Redis service is always provided; locally the suite is skipped without it.
if (!url && process.env.CI) {
  throw new Error("REDIS_TEST_URL must be set in CI");
}

describe.skipIf(!url)("Redis rate-limit store (live)", () => {
  describeStoreContract("redis", () =>
    new RedisRateLimitStore({ url: url!, keyPrefix: "mcpsdb:test:contract:" })
  );

  const TIERS = {
    unauthenticated: { maxQueriesPerMinute: 0, maxRowsPerHour: 0 },
    public_viewer: { maxQueriesPerMinute: 0, maxRowsPerHour: 0 },
    analyst: { maxQueriesPerMinute: 50, maxRowsPerHour: 1000 },
    admin: { maxQueriesPerMinute: 0, maxRowsPerHour: 0 },
  };
  const stores: RedisRateLimitStore[] = [];
  afterAll(async () => {
    await Promise.all(stores.map((s) => s.close()));
  });

  it("permits only one four-row release with five remaining across replicas", async () => {
    const keyPrefix = "mcpsdb:test:race:" + Date.now() + ":";
    const limits = { ...TIERS, analyst: { maxRowsPerHour: 5, maxQueriesPerMinute: 10 } };
    const replicas = [1, 2].map(() => {
      const store = new RedisRateLimitStore({ url: url!, keyPrefix });
      stores.push(store);
      return new RateLimiter(limits, { store });
    });
    const outcomes = await Promise.allSettled(replicas.map(r => r.chargeReleasedRows("same", "analyst", 4)));
    expect(outcomes.filter(o => o.status === "fulfilled")).toHaveLength(1);
    expect(await replicas[0].acquire("same", "analyst")).toMatchObject({ remainingRows: 1 });
    await replicas[1].chargeReleasedRows("same", "analyst", 1);
    expect(await replicas[0].acquire("same", "analyst")).toMatchObject({ allowed: false });
  });

  it("enforces one shared limit across separate gateway replicas", async () => {
    // Two independent clients stand in for two replicas
    const prefix = `mcpsdb:test:replicas:${Date.now()}:`;
    const replicaA = new RedisRateLimitStore({ url: url!, keyPrefix: prefix });
    const replicaB = new RedisRateLimitStore({ url: url!, keyPrefix: prefix });
    stores.push(replicaA, replicaB);
    const limiterA = new RateLimiter(TIERS, { store: replicaA, keySecret: "shared-secret" });
    const limiterB = new RateLimiter(TIERS, { store: replicaB, keySecret: "shared-secret" });

    const results = await Promise.all(
      Array.from({ length: 200 }, (_, i) =>
        (i % 2 === 0 ? limiterA : limiterB).acquire("agent@corp.example", "analyst")
      )
    );
    expect(results.filter((r) => r.allowed).length).toBe(50);

    // Rows recorded on one replica count on the other
    await limiterA.recordRows("viewer@corp.example", 1000);
    const viaB = await limiterB.acquire("viewer@corp.example", "analyst");
    expect(viaB.allowed).toBe(false);
    if (!viaB.allowed) expect(viaB.code).toBe("ROW_BUDGET");
    await limiterA.reset();
  });

  it("uses a single Redis client, even under concurrency and while it reports not-ready", async () => {
    const store = new RedisRateLimitStore({ url: url!, keyPrefix: `mcpsdb:test:single:${Date.now()}:` });
    stores.push(store);
    const limiter = new RateLimiter(TIERS, { store, commandTimeoutSeconds: 5 });
    await Promise.all(Array.from({ length: 300 }, (_, i) => limiter.acquire(`p${i % 8}`, "analyst")));
    expect(store.clientsCreated).toBe(1);

    // Simulate the client briefly reporting not-ready (as during a reconnect):
    // the store must keep using it rather than creating new clients.
    const client = (store as any).client;
    Object.defineProperty(client, "isReady", { get: () => false, configurable: true });
    await Promise.all(Array.from({ length: 50 }, () => limiter.acquire("p-not-ready", "analyst")));
    expect(store.clientsCreated).toBe(1);
    delete (client as any).isReady;
    await limiter.reset();
  });

  it("does not open a new connection per call while Redis is unreachable", async () => {
    const dead = new RedisRateLimitStore({ url: "redis://127.0.0.1:1", connectTimeoutSeconds: 0.2 });
    stores.push(dead);
    const limiter = new RateLimiter(TIERS, { store: dead, commandTimeoutSeconds: 0.3, metrics: new MetricsRegistry() });
    const results = await Promise.all(Array.from({ length: 100 }, () => limiter.acquire("agent", "analyst")));
    expect(results.every((r) => !r.allowed)).toBe(true);
    expect(dead.clientsCreated).toBe(1);
  });

  it("denies (fails closed) when Redis cannot be reached", async () => {
    const metrics = new MetricsRegistry();
    const dead = new RedisRateLimitStore({
      url: "redis://127.0.0.1:1",
      connectTimeoutSeconds: 0.2,
    });
    stores.push(dead);
    const limiter = new RateLimiter(TIERS, { store: dead, commandTimeoutSeconds: 0.5, metrics });
    const res = await limiter.acquire("agent", "analyst");
    expect(res.allowed).toBe(false);
    if (!res.allowed) expect(res.code).toBe("STORE_UNAVAILABLE");
    expect(await limiter.ping()).toBe(false);
    expect(
      metrics.getCounter("mcp_secure_db_rate_limit_store_errors_total", { op: "consume" })
    ).toBe(1);
  });
});

describe.skipIf(!url)("Gateway with the shared Redis store (live)", () => {
  async function call(instance: any, query: string) {
    const res = await instance.server.fetch(
      new Request("http://localhost/mcp", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
          authorization: "Bearer gw-analyst-key",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "execute_analytical_sql", arguments: { query } },
        }),
      })
    );
    const text = await res.text();
    const line = text.trim().startsWith("{")
      ? text
      : text.split(/\r?\n/).filter((l: string) => l.startsWith("data:")).pop()!.slice(5);
    return JSON.parse(line).result;
  }

  it("shares one limit across two gateway instances and fails closed without Redis", async () => {
    const { createSecureMcpServer } = await import("../../src/index.js");
    const { resolvePolicyObject } = await import("../../src/policy/loader.js");
    const { AuditLogger } = await import("../../src/database/audit.js");
    const prevKeys = process.env.MCP_SECURE_DB_API_KEYS;
    process.env.MCP_SECURE_DB_API_KEYS = JSON.stringify([
      { token: "gw-analyst-key", principal: "gw-analyst@corp.example", role: "analyst" },
    ]);
    const doc = (prefix: string) => ({
      version: 1,
      roles: {
        analyst: {
          tables: ["customers"],
          rate_limit: { max_queries_per_minute: 4, max_rows_per_hour: 100000 },
        },
      },
      rate_limiting: { store: "redis", key_prefix: prefix },
    });
    const prefix = `mcpsdb:test:gw:${Date.now()}:`;
    const replicas = [0, 1].map(() =>
      createSecureMcpServer({
        policy: resolvePolicyObject(doc(prefix), process.cwd()),
        rateLimitStore: new RedisRateLimitStore({ url: url!, keyPrefix: prefix }),
      })
    );
    const audit = new AuditLogger({ enablePersistence: false });
    const offline = createSecureMcpServer({
      policy: resolvePolicyObject(doc(prefix), process.cwd()),
      rateLimitStore: new RedisRateLimitStore({ url: "redis://127.0.0.1:1", connectTimeoutSeconds: 0.2 }),
      audit,
    });
    try {
      const outcomes: boolean[] = [];
      const denials: string[] = [];
      for (let i = 0; i < 6; i++) {
        const r = await call(replicas[i % 2], "SELECT id FROM customers LIMIT 1");
        if (r.isError) denials.push(r.content[0].text);
        outcomes.push(!r.isError);
      }
      expect(outcomes, JSON.stringify(denials)).toEqual([true, true, true, true, false, false]);

      const ready = await replicas[0].server.fetch(new Request("http://localhost/readyz"));
      expect(ready.status).toBe(200);
      expect(await ready.json()).toMatchObject({ rateLimitStore: { kind: "redis", ok: true } });

      const notReady = await offline.server.fetch(new Request("http://localhost/readyz"));
      expect(notReady.status).toBe(503);
      const denied = await call(offline, "SELECT id FROM customers LIMIT 1");
      expect(denied.isError).toBe(true);
      expect(denied.content[0].text).toContain("Rate-limit store unavailable");
      expect(audit.getEntries(10).some((e) => e.ruleFired === "rate_limit_store_unavailable")).toBe(true);
    } finally {
      for (const inst of [...replicas, offline]) {
        await inst.closeResources();
        await inst.engine.close();
      }
      if (prevKeys === undefined) delete process.env.MCP_SECURE_DB_API_KEYS;
      else process.env.MCP_SECURE_DB_API_KEYS = prevKeys;
    }
  }, 30000);
});
