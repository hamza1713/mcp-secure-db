import { expect, it } from "vitest";
import { dates, verifyRevenue } from "../scripts/demo-revenue.js";

const orders = [
  ["a", "2026-01-01", "delivered", "100.00"],
  ["a", "2026-01-02", "cancelled", "50.00"],
  ["b", "2026-01-02", "delivered", "20.00"],
  ["a", "2026-01-02", "returned", "0.10"],
  ["a", "2026-01-03", "delivered", "0.20"],
];
const answer = { month: "2026-01-01T00:00:00.000Z", orders: "2", revenue: "0.30" };

it("counts from the inclusive date within a single tenant, including returns", () => {
  expect(new Set(dates).size).toBe(15);
  verifyRevenue(orders, "a", "2026-01-02", [answer]);
  verifyRevenue(orders, "a", "2027-01-01", []);
});

it("rejects cross-tenant totals, extra columns and incomplete or inaccurate results", () => {
  for (const rows of [[], [answer, answer], [{ ...answer, hidden: true }],
    [{ ...answer, revenue: "20.30" }], [{ ...answer, orders: 1 }],
    [{ ...answer, revenue: "0.301" }], [{ ...answer, month: "2026-02-01" }]]) {
    expect(() => verifyRevenue(orders, "a", "2026-01-02", rows)).toThrow();
  }
});
