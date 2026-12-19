import { expect, it } from "vitest";
import { MemoryRateLimitStore, type RowCharge } from "../src/security/rate-limit-store.js";
import { RateLimiter } from "../src/security/rate-limiter.js";
import { applyAggregatePrivacyPostProcess } from "../src/security/group-size.js";

it.each([1, 2])("reconciles a charge after %i lost replies", async lost => {
  const store = new MemoryRateLimitStore();
  const charge = store.chargeIfFits.bind(store);
  const ids: string[] = [];
  store.chargeIfFits = async (c: RowCharge, cancel = false) => {
    const allowed = await charge(c, cancel);
    ids.push(c.id);
    if (!cancel && ids.length <= lost) throw new Error("reply lost");
    return allowed;
  };
  const limiter = new RateLimiter(undefined, { store });
  const before = await limiter.acquire("user", "analyst");
  const call = limiter.chargeReleasedRows("user", "analyst", 50);
  if (lost === 1) await call;
  else await expect(call).rejects.toThrow(/AccountingUnavailable/);
  const after = await limiter.acquire("user", "analyst");
  expect(new Set(ids).size).toBe(1);
  expect(before.allowed && after.allowed && before.remainingRows - after.remainingRows).toBe(lost === 1 ? 50 : 0);
});

it("rounds decimal text exactly without changing labels or grouping keys", () => {
  const row = { label: "105", n: "9007199254740993123", amount: "2.49999999999999999", key: "4" };
  const options = { noiseMode: "rounding" as const, groupByColumns: new Set(["key"]),
    numericTextColumns: new Set(["n", "amount", "key"]) };
  applyAggregatePrivacyPostProcess(Object.keys(row), [row], options);
  expect(row).toEqual({ label: "105", n: "9007199254740993125", amount: "0", key: "4" });
  expect(() => applyAggregatePrivacyPostProcess(["n"], [{ n: "NaN" }], options)).toThrow();
});
