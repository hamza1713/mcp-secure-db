import { expect, it, vi } from "vitest";
import { QueryAdmission, guardedDispatch } from "../src/security/query-admission.js";
import { resolvePolicyObject } from "../src/policy/loader.js";
import { createSecureMcpServer } from "../src/index.js";
import { callTool } from "./helpers/local-oauth.js";

const limits = { max_active: 2, per_principal: 1, deadline_ms: 100 };
it.each([{ max_active: 0 }, { per_principal: -1 }, { deadline_ms: 0 }, { max_active: 999999 }, { typo: 1 }])(
  "denies invalid work limits %j", work => {
    expect(() => resolvePolicyObject({ version: 1, roles: {}, work }, process.cwd())).toThrow();
  }
);

it("keeps capacity reserved through timeout and cancellation until work settles", async () => {
  const gate = new QueryAdmission(limits);
  let finish!: () => void;
  const pending = new Promise<void>(resolve => { finish = resolve; });
  const client = new AbortController();
  const permit = vi.fn();
  const first = gate.run("alice", client.signal, async signal => {
    await pending;
    await guardedDispatch(signal, permit)();
  });
  const ok = async () => "ok";
  expect(await gate.run("alice", undefined, ok)).toMatchObject({ isError: true });
  const second = gate.run("bob", undefined, () => pending);
  client.abort();
  expect(await first).toMatchObject({ isError: true });
  expect(await second).toMatchObject({ content: [{ text: expect.stringContaining("QueryTimeout") }] });
  expect(await gate.run("eve", undefined, ok)).toMatchObject({ isError: true });
  finish();
  await new Promise(resolve => setImmediate(resolve));
  expect(permit).not.toHaveBeenCalled();
  expect(await gate.run("alice", undefined, ok)).toBe("ok");
});

it("shares capacity across SQL and templates and rejects oversized SQLite retrieval", async () => {
  const policy = resolvePolicyObject({ version: 1, roles: { analyst: { tables: ["customers"] } },
    work: { max_active: 1 }, results: { max_bytes: 4096 },
    templates: [{ name: "ids", description: "Customer IDs", allowed_roles: ["analyst"],
      sql: "SELECT id FROM customers LIMIT 1", parameters: {} }],
  }, process.cwd());
  const inst = createSecureMcpServer({ policy });
  const token = "token-analyst-demo";
  let resume!: () => void;
  const blocked = new Promise<void>(resolve => { resume = resolve; });
  const execute = inst.engine.executeQuery.bind(inst.engine);
  const spy = vi.spyOn(inst.engine, "executeQuery").mockImplementationOnce(async (...args) => {
    await blocked;
    return execute(...args);
  });
  try {
    const first = callTool(inst, "execute_analytical_sql", { query: "SELECT id FROM customers LIMIT 1" }, token);
    await vi.waitFor(() => expect(spy).toHaveBeenCalled(), { timeout: 10000 });
    const denied = await callTool(inst, "ids", {}, token);
    expect(denied.content[0].text).toContain("Overloaded");
    resume();
    expect((await first).isError).toBeUndefined();
    expect((await callTool(inst, "ids", {}, token)).isError).toBeUndefined();
    await expect(execute("SELECT '" + "x".repeat(1500) + "' AS value FROM customers LIMIT 5", "analyst", "a"))
      .rejects.toThrow(/ResultTooLarge/);
  } finally {
    resume();
    await inst.closeResources();
    await inst.engine.close();
  }
});
