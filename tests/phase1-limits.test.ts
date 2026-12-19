import { expect, it } from "vitest";
import { checkedResult } from "../src/security/result-release.js";
import { compileAndValidateTemplate } from "../src/security/template-engine.js";
import { PostgresQueryEngine } from "../src/database/postgres-adapter.js";
import { resolvePolicyObject } from "../src/policy/loader.js";

it("measures the complete escaped UTF-8 tool result", () => {
  const data = { rows: [{ text: 'اردو "🙂"'.repeat(100) }] };
  const size = Buffer.byteLength(JSON.stringify(checkedResult(data, 10000)));
  expect(checkedResult(data, size).content).toHaveLength(1);
  expect(() => checkedResult(data, size - 1)).toThrow(/ResultTooLarge/);
});

it("uses the parsed outer limit and preserves placeholders", async () => {
  const policy = resolvePolicyObject({
    version: 1, engine: { type: "postgres" }, roles: { analyst: { tables: ["customers"] } },
    adhoc_sql: { default_limit: 100, max_rows: 1000 },
    templates: [{ name: "bounded", description: "Bounded", allowed_roles: ["analyst"],
      sql: "SELECT id FROM customers WHERE name = :word", parameters: { word: { type: "string" } } }],
  }, process.cwd());
  const engine = new PostgresQueryEngine();
  try {
    const compile = (suffix: string) => compileAndValidateTemplate(
      { ...policy.templates[0], sql: policy.templates[0].sql + suffix },
      "postgresql", (sql, role) => engine.validate(sql, role));
    for (const n of [500, 1000]) expect(compile(" LIMIT " + n).limitApplied).toBe(n);
    expect(() => compile(" LIMIT 1001")).toThrow();
    const nested = compile(" AND id IN (SELECT id FROM customers LIMIT 10)");
    expect(nested.parameterizedSql).toMatch(/\$1[\s\S]*LIMIT 10[\s\S]*LIMIT 100$/);
    expect(compile(" AND name <> 'LIMIT'").parameterizedSql).toMatch(/LIMIT 100$/);
  } finally {
    await engine.close();
  }
});
