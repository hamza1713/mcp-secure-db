import { expect, it } from "vitest";
import { reconcile } from "../scripts/demo-evidence.js";
import { dates } from "../scripts/demo-revenue.js";
import type { AuditLogEntry } from "../src/types.js";

const answers = ["tenant_acme", "tenant_globex"].flatMap((tenantId, n) =>
  dates.map((since, i) => ({
    tenantId, since, requestId: `req_${n}_${i}`, rowCount: i, principal: "user" + n,
  })));
const events: AuditLogEntry[] = answers.map((answer, i) => ({
  ...answer, status: "RELEASE_INTENT", role: "analyst", id: "audit_" + i,
  tool: "monthly_revenue", entryHash: "a".repeat(64), timestamp: "", query: "private sql",
}));

it("matches every answer independent of event order and omits identities and SQL", () => {
  const report = reconcile(answers, events, [...events].reverse());
  expect(report).toHaveLength(30);
  expect(JSON.stringify(report)).not.toMatch(/user0|private sql|principal/);
});

it("rejects incomplete coverage, repeated requests and missing or duplicate intents", () => {
  expect(() => reconcile(answers.slice(1), events, events)).toThrow();
  expect(() => reconcile([...answers, answers[0]], events, events)).toThrow();
  expect(() => reconcile(answers, events.slice(1), events)).toThrow();
  expect(() => reconcile(answers, events, [...events, events[0]])).toThrow();
});

it("rejects a receipt that disagrees with the observation or local record", () => {
  for (const change of [{ tenantId: "tenant_globex" }, { role: "admin" as const },
    { principal: "user1" }, { tool: "other" }, { rowCount: 42 }, { id: "audit_other" },
    { entryHash: "b".repeat(64) }, { status: "SUCCESS" as const }]) {
    const remote = [{ ...events[0], ...change }, ...events.slice(1)];
    expect(() => reconcile(answers, events, remote)).toThrow();
  }
});
