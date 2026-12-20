import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";

export const dates = [
  "2025-01-01", "2025-03-31", "2025-04-01", "2025-07-15", "2025-12-31",
  "2026-01-01", "2026-02-28", "2026-03-01", "2026-06-30", "2026-07-01",
  "2026-10-01", "2026-11-20", "2026-11-30", "2026-12-01", "2027-01-01",
];

// Read only the disposable demo fixture. The gateway never receives admin credentials.
export function loadOrders(): string[][] {
  const data = execFileSync("docker", [
    "compose", "-f", "docker-compose.demo.yml", "exec", "-T", "postgres",
    "psql", "-XAt", "-U", "postgres", "-d", "mcp_demo", "-v", "ON_ERROR_STOP=1",
    "-c", "SELECT tenant_id, order_date, status, total_amount FROM public.orders",
  ], { encoding: "utf8", maxBuffer: 16 * 1024 * 1024 });
  const orders = data.trim().split(/\r?\n/).map(line => line.split("|"));
  for (const tenant of ["tenant_acme", "tenant_globex"]) {
    assert.equal(orders.filter(row => row[0] === tenant).length, 15000, "unexpected demo fixture");
  }
  return orders;
}

function cents(amount: unknown): bigint {
  const value = String(amount);
  assert.match(value, /^\d+(?:\.\d{1,2})?$/);
  const [whole, fraction = ""] = value.split(".");
  return BigInt(whole + fraction.padEnd(2, "0"));
}

export function verifyRevenue(orders: string[][], tenant: string, since: string,
  rows: Record<string, unknown>[]): void {
  const totals = new Map<string, { count: number; sum: bigint }>();
  for (const [owner, date, status, amount] of orders) {
    if (owner !== tenant || date < since || status === "cancelled") continue;
    const key = date.slice(0, 7);
    const month = totals.get(key) ?? { count: 0, sum: 0n };
    month.count++;
    month.sum += cents(amount);
    totals.set(key, month);
  }
  assert.equal(rows.length, totals.size);
  [...totals.keys()].sort().forEach((key, i) => {
    const row = rows[i];
    const expected = totals.get(key)!;
    assert.deepEqual(Object.keys(row).sort(), ["month", "orders", "revenue"]);
    assert.equal(row.month, key + "-01T00:00:00.000Z");
    assert.equal(String(row.orders), String(expected.count));
    assert.equal(cents(row.revenue), expected.sum);
  });
}
