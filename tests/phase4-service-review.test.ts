import { expect, it } from "vitest";
import { measure } from "../scripts/service-review.js";

const head = "c".repeat(40);
const at = (n: number) => new Date(Date.UTC(2026, 0, 1, 0, n)).toISOString();
const build = { workflow: "count_v1", imageSha256: "a".repeat(64), policySha256: "b".repeat(64) };
const config = {
  ...build, commit: head, normalRps: 1, peakRps: 1.5, baselineRef: "private",
  signedReleaseRef: "private", correctnessRef: "private", clientChecksRef: "private",
  outageAndAlertRef: "private", rollbackSeconds: 900, rollbackAndReceiptsRef: "private",
  onCallRef: "private", supportTermsRef: "private", retentionRef: "private",
  restoreDrillRef: "private", securityApprovalRef: "private", peakStart: at(0), soakStart: at(60),
};
const cycle = { start: at(1500), end: at(1560), ownerReviewRef: "owner",
  coverageRef: "rota", renewalRef: "renewal" };
const row = { ...build, eligible: 200, correct: 199, below750ms: 190,
  unauthorizedRows: 0, identityMismatches: 0, missingReceipts: 0, unexplainedApprovals: 0 };
function* minutes(length = 1500, index = 0, change: Record<string, unknown> = {}) {
  for (let i = 0; i < length; i++) yield { ...row, start: at(i), ...(i === index ? change : {}) };
}

it("accepts exact service thresholds but requires a distinct complete cycle for expansion", async () => {
  expect(await measure(config, head, "staging", minutes())).toEqual([]);
  expect(await measure(config, head, "expansion", minutes())).toHaveLength(1);
  const full = { ...config, cycle };
  expect(await measure(full, head, "expansion", minutes(1560))).toEqual([]);
  expect(await measure(full, head, "expansion", minutes(1559))).toHaveLength(1);
  expect(await measure(full, head, "expansion", minutes(1560), Date.parse(at(1559)))).toHaveLength(1);
});

it("rejects missing, repeated, extra, mismatched and impossible measurements", async () => {
  for (const change of [{ start: at(0) }, { workflow: "other" }, { imageSha256: "d".repeat(64) },
    { policySha256: "e".repeat(64) }, { correct: 201 }, { below750ms: -1 }]) {
    expect(await measure(config, head, "staging", minutes(1500, 1, change))).toHaveLength(1);
  }
  expect(await measure(config, head, "staging", minutes(1499))).toHaveLength(1);
  expect(await measure(config, head, "staging", minutes(1501))).toHaveLength(1);
});

it("stops on a single incident irrespective of overall rates", async () => {
  for (const kind of ["unauthorizedRows", "identityMismatches", "missingReceipts", "unexplainedApprovals"]) {
    expect((await measure(config, head, "staging", minutes(1500, 30, { [kind]: 1 })))[0]).toMatch(/^STOP/);
  }
});

it("detects missed targets per window, insufficient traffic and incomplete approvals", async () => {
  expect(await measure(config, head, "staging", minutes(1500, 60, { correct: 198, below750ms: 189 })))
    .toEqual(["soak correctness below target", "soak p95 at or above 750 ms"]);
  expect(await measure({ ...config, peakRps: 2 }, head, "staging", minutes())).toEqual(["peak insufficient load"]);
  for (const change of [{ rollbackSeconds: 901 }, { onCallRef: "" }, { securityApprovalRef: " " },
    { soakStart: at(59) }, { commit: "d".repeat(40) }]) {
    expect(await measure({ ...config, ...change }, head, "staging", minutes())).toHaveLength(1);
  }
});
