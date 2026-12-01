/**
 * Live Redis checks for the shared approval store (needs REDIS_TEST_URL):
 * two stores stand in for two gateway replicas sharing one Redis.
 */
import { describe, it, expect, afterAll } from "vitest";
import crypto from "node:crypto";
import { RedisApprovalStore, type ApprovalRecord } from "../../src/security/approvals.js";

const url = process.env.REDIS_TEST_URL;
if (!url && process.env.CI) {
  throw new Error("REDIS_TEST_URL must be set in CI");
}

describe.skipIf(!url)("Redis approval store (live)", () => {
  const prefix = `mcpsdb:test:${crypto.randomBytes(4).toString("hex")}:`;
  const a = url ? new RedisApprovalStore({ url, keyPrefix: prefix }) : (undefined as never);
  const b = url ? new RedisApprovalStore({ url, keyPrefix: prefix }) : (undefined as never);
  afterAll(async () => {
    await a?.close();
    await b?.close();
  });

  const record = (id: string, now: number): ApprovalRecord => ({
    id,
    status: "pending",
    level: "second_person",
    rules: ["usage"],
    tool: "execute_analytical_sql",
    queryPreview: "SELECT 1",
    binding: "bind-1",
    requester: { principal: "alice", baseRole: "analyst" },
    createdAt: now,
    expiresAt: now + 60_000,
  });

  it("shares approvals across replicas and lets exactly one replica consume each", async () => {
    const now = Date.now();
    const id = `apr_${crypto.randomBytes(8).toString("hex")}`;
    await a.create(record(id, now));
    expect((await b.listPending(now, 50)).map((r) => r.id)).toContain(id);
    expect(await b.decide(id, "approved", "bob", "ok", now)).toMatchObject({ status: "approved", decidedBy: "bob" });
    expect(await a.decide(id, "denied", "eve", undefined, now)).toBeNull();
    expect(await a.consume(id, "wrong-binding", now, false)).toBe(false);

    const results = await Promise.all(
      Array.from({ length: 20 }, (_, i) => (i % 2 ? a : b).consume(id, "bind-1", now, false))
    );
    expect(results.filter(Boolean)).toHaveLength(1);
    expect((await a.listPending(now, 50)).map((r) => r.id)).not.toContain(id);
  });

  it("refuses expired approvals and a second concurrent break-glass", async () => {
    const now = Date.now();
    const id = `apr_${crypto.randomBytes(8).toString("hex")}`;
    await a.create({ ...record(id, now), status: "approved" });
    expect(await b.consume(id, "bind-1", now + 120_000, false)).toBe(false);

    const bg = { principal: `p-${id}`, reason: "incident", startedAt: now, expiresAt: now + 60_000 };
    const starts = await Promise.all([a.startBreakGlass(bg), b.startBreakGlass(bg)]);
    expect(starts.filter(Boolean)).toHaveLength(1);
    expect(await b.getBreakGlass(bg.principal, now)).toMatchObject({ reason: "incident" });
  });
});
