/**
 * Phase 2 / M2: human approval for sensitive queries, and break-glass.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { resolvePolicyObject } from "../src/policy/loader.js";
import { createSecureMcpServer, type SecureMcpServerInstance } from "../src/index.js";
import { AuditLogger } from "../src/database/audit.js";
import {
  bindingHash,
  evaluateApprovalRules,
  isOutsideHours,
  MemoryApprovalStore,
  type ApprovalRecord,
} from "../src/security/approvals.js";
import { approvalBody, callTool, startLocalOAuth, type LocalOAuth } from "./helpers/local-oauth.js";

const resolve = (doc: unknown) => resolvePolicyObject(doc, process.cwd());

function policyDoc(overrides: Record<string, unknown> = {}) {
  return {
    version: 1,
    roles: {
      public_viewer: { tables: ["customers"] },
      analyst: { tables: ["customers", "api_usage"] },
      admin: { tables: ["customers", "api_usage"], can_approve: true, can_break_glass: true },
    },
    approvals: {
      rules: [
        { name: "usage_needs_second_person", level: "second_person", when: { tables: ["api_usage"] } },
        { name: "big_pulls_confirm", level: "confirm", when: { row_limit_above: 500 } },
      ],
      ttl_seconds: 300,
      allow_non_oauth_approvers: true,
    },
    break_glass: { enabled: true, max_ttl_seconds: 600, min_reason_length: 15 },
    templates: [
      {
        name: "usage_by_endpoint",
        description: "Usage rows for one endpoint",
        allowed_roles: ["analyst", "admin"],
        sql: "SELECT endpoint, request_count FROM api_usage WHERE endpoint = :endpoint LIMIT 50",
        parameters: { endpoint: { type: "string", max_length: 100 } },
      },
    ],
    ...overrides,
  };
}

describe("approval rules", () => {
  const rules = resolve(
    policyDoc({
      approvals: {
        rules: [
          { name: "ra", level: "confirm", when: { tables: ["api_usage"] } },
          { name: "rb", level: "second_person", when: { agents: ["*"], tables: ["api_usage"] } },
          { name: "rc", level: "user_step_up", when: { pii: true } },
          { name: "rd", level: "confirm", when: { roles: ["public_viewer"] } },
        ],
      },
    })
  ).approvals.rules;
  const base = { baseRole: "analyst", tablesAccessed: ["api_usage"], readsPii: false };

  it("matches when every condition holds and picks the strictest level", () => {
    expect(evaluateApprovalRules(rules, base)).toEqual({ level: "confirm", rules: ["ra"] });
    expect(evaluateApprovalRules(rules, { ...base, agentId: "claude" })).toEqual({
      level: "second_person",
      rules: ["ra", "rb"],
    });
    expect(evaluateApprovalRules(rules, { ...base, tablesAccessed: ["customers"], readsPii: true })).toEqual({
      level: "user_step_up",
      rules: ["rc"],
    });
    expect(evaluateApprovalRules(rules, { ...base, tablesAccessed: ["customers"] })).toBeNull();
  });

  it("checks the weekly window in the rule's own time zone", () => {
    const w = { start: "09:00", end: "17:00", timezone: "Asia/Karachi", days: ["mon", "tue", "wed", "thu", "fri"] };
    // 2026-12-01 is a Tuesday. 06:00 UTC = 11:00 in Karachi (UTC+5): inside.
    expect(isOutsideHours(w, new Date("2026-12-01T06:00:00Z"))).toBe(false);
    // 14:00 UTC = 19:00 in Karachi: outside.
    expect(isOutsideHours(w, new Date("2026-12-01T14:00:00Z"))).toBe(true);
    // Saturday: outside.
    expect(isOutsideHours(w, new Date("2026-12-05T06:00:00Z"))).toBe(true);
    // Overnight window 22:00-06:00.
    const night = { ...w, start: "22:00", end: "06:00", timezone: "UTC" };
    expect(isOutsideHours(night, new Date("2026-12-01T23:30:00Z"))).toBe(false);
    expect(isOutsideHours(night, new Date("2026-12-01T12:00:00Z"))).toBe(true);
  });

  it.each([
    ["duplicate rule names", { approvals: { rules: [{ name: "xx", level: "confirm" }, { name: "xx", level: "confirm" }] } }],
    ["an unknown role", { approvals: { rules: [{ name: "xx", level: "confirm", when: { roles: ["ghost"] } }] } }],
    ["an unknown time zone", {
      approvals: { rules: [{ name: "xx", level: "confirm", when: { outside_hours: { start: "09:00", end: "17:00", timezone: "Mars/Olympus" } } }] },
    }],
    ["a bad level", { approvals: { rules: [{ name: "xx", level: "maybe" }] } }],
  ])("rejects %s", (_l, overrides) => {
    expect(() => resolve(policyDoc(overrides))).toThrow(/PolicyValidationError/);
  });

  it("keeps approvals and break-glass off unless configured, and never on agent grants", () => {
    const off = resolve({ version: 1, roles: {} });
    expect(off.approvals.enabled).toBe(false);
    expect(off.breakGlass.enabled).toBe(false);
    const p = resolve(policyDoc({ agents: { claude: {} } }));
    expect(p.grants.admin.policy.canApprove).toBe(true);
    expect(p.grants["admin~claude"].policy.canApprove).toBe(false);
    expect(p.grants["admin~claude"].policy.canBreakGlass).toBe(false);
  });
});

describe("approval store", () => {
  const rec = (over: Partial<ApprovalRecord> = {}): ApprovalRecord => ({
    id: "apr_1",
    status: "pending",
    level: "second_person",
    rules: ["r"],
    tool: "execute_analytical_sql",
    queryPreview: "SELECT 1",
    binding: "b1",
    requester: { principal: "alice", baseRole: "analyst" },
    createdAt: 1000,
    expiresAt: 10_000,
    ...over,
  });

  it("binds every field of the request", () => {
    const b = { tool: "t", sql: "SELECT 1", principal: "p", grantKey: "analyst" };
    const h = bindingHash(b);
    for (const change of [
      { sql: "SELECT 2" },
      { params: { a: 1 } },
      { principal: "q" },
      { agentId: "claude" },
      { tenantId: "t2" },
      { grantKey: "analyst~claude" },
      { tool: "u" },
    ]) {
      expect(bindingHash({ ...b, ...change })).not.toBe(h);
    }
  });

  it("is single use, binding-checked and expiring", async () => {
    const s = new MemoryApprovalStore();
    await s.create(rec());
    expect(await s.consume("apr_1", "b1", 2000, false)).toBe(false); // still pending
    expect(await s.decide("apr_1", "approved", "bob", undefined, 2000)).toMatchObject({ status: "approved" });
    expect(await s.decide("apr_1", "denied", "bob", undefined, 2000)).toBeNull(); // no longer pending
    expect(await s.consume("apr_1", "other", 2000, false)).toBe(false);
    expect(await s.consume("apr_1", "b1", 20_000, false)).toBe(false); // expired
    expect(await s.consume("apr_1", "b1", 2000, false)).toBe(true);
    expect(await s.consume("apr_1", "b1", 2000, false)).toBe(false); // used
  });

  it("allows one active break-glass per person", async () => {
    const s = new MemoryApprovalStore();
    const bg = { principal: "alice", reason: "incident 42", startedAt: 0, expiresAt: 1000 };
    expect(await s.startBreakGlass(bg)).toBe(true);
    expect(await s.startBreakGlass({ ...bg, startedAt: 500 })).toBe(false);
    expect(await s.getBreakGlass("alice", 500)).not.toBeNull();
    expect(await s.getBreakGlass("alice", 1500)).toBeNull();
    expect(await s.startBreakGlass({ ...bg, startedAt: 1500, expiresAt: 2500 })).toBe(true);
  });
});

describe("approvals end to end (API keys)", () => {
  const KEYS = [
    { token: "m2-analyst", role: "analyst", principal: "alice@example.com" },
    { token: "m2-analyst-2", role: "analyst", principal: "carol@example.com" },
    { token: "m2-admin", role: "admin", principal: "bob@example.com" },
  ];
  let savedKeys: string | undefined;
  let clockMs = Date.parse("2026-12-01T10:00:00Z");
  const instances: SecureMcpServerInstance[] = [];

  function gateway(doc = policyDoc()) {
    const audit = new AuditLogger({ enablePersistence: false });
    const inst = createSecureMcpServer({ policy: resolve(doc), audit, oauth: null, now: () => clockMs });
    instances.push(inst);
    return { inst, audit };
  }

  const sql = (inst: SecureMcpServerInstance, query: string, key: string, approval_id?: string) =>
    callTool(inst, "execute_analytical_sql", { query, ...(approval_id ? { approval_id } : {}) }, key);

  beforeAll(() => {
    savedKeys = process.env.MCP_SECURE_DB_API_KEYS;
    process.env.MCP_SECURE_DB_API_KEYS = JSON.stringify(KEYS);
  });
  afterAll(async () => {
    if (savedKeys === undefined) delete process.env.MCP_SECURE_DB_API_KEYS;
    else process.env.MCP_SECURE_DB_API_KEYS = savedKeys;
    for (const inst of instances) {
      await inst.closeResources();
      await inst.engine.close();
    }
  });

  it("holds a matching query until a second person approves, then runs it exactly once", async () => {
    const { inst, audit } = gateway();
    const q = "SELECT endpoint, request_count FROM api_usage ORDER BY id LIMIT 5";

    // Unmatched queries run as before.
    expect((await sql(inst, "SELECT id FROM customers LIMIT 5", "m2-analyst")).isError).toBeUndefined();

    const held = await sql(inst, q, "m2-analyst");
    expect(held.isError).toBe(true);
    const req = approvalBody(held);
    expect(req).toMatchObject({ kind: "ApprovalRequired", level: "second_person", rules: ["usage_needs_second_person"] });

    // Still pending.
    expect(approvalBody(await sql(inst, q, "m2-analyst", req.approval_id))).toMatchObject({ status: "pending" });

    // The requester cannot approve their own second_person request; another analyst has no rights.
    const self = await callTool(inst, "approve_query", { approval_id: req.approval_id }, "m2-analyst");
    expect(self.content[0].text).toMatch(/Self-approval is not allowed/);
    const peer = await callTool(inst, "approve_query", { approval_id: req.approval_id }, "m2-analyst-2");
    expect(peer.content[0].text).toMatch(/can_approve/);

    // The admin sees and approves it.
    const pending = JSON.parse((await callTool(inst, "list_pending_approvals", {}, "m2-admin")).content[0].text);
    expect(pending.pending.map((r: any) => r.approval_id)).toContain(req.approval_id);
    const ok = await callTool(inst, "approve_query", { approval_id: req.approval_id, reason: "ticket 7" }, "m2-admin");
    expect(ok.isError).toBeUndefined();

    // A different query or caller cannot use the approval.
    const other = await sql(inst, `${q} OFFSET 1`, "m2-analyst", req.approval_id);
    expect(approvalBody(other).reason).toMatch(/different request/);
    const stolen = await sql(inst, q, "m2-analyst-2", req.approval_id);
    expect(approvalBody(stolen).reason).toMatch(/different request/);

    const run = await sql(inst, q, "m2-analyst", req.approval_id);
    expect(run.isError).toBeUndefined();
    expect(JSON.parse(run.content[0].text).rowCount).toBe(5);

    const again = await sql(inst, q, "m2-analyst", req.approval_id);
    expect(approvalBody(again).reason).toMatch(/already used/);

    const statuses = audit.getEntries(100).map((e) => e.status);
    expect(statuses).toEqual(expect.arrayContaining(["PENDING_APPROVAL", "APPROVED", "DENIED_APPROVAL"]));
  });

  it("lets the caller confirm a confirm-level request itself", async () => {
    const { inst } = gateway();
    const q = "SELECT id, name FROM customers LIMIT 900";
    const req = approvalBody(await sql(inst, q, "m2-analyst"));
    expect(req.level).toBe("confirm");
    expect((await sql(inst, q, "m2-analyst", req.approval_id)).isError).toBeUndefined();
  });

  it("refuses a denied request, and lets a requester withdraw their own", async () => {
    const { inst } = gateway();
    const q = "SELECT COUNT(*) AS n FROM api_usage";
    const a = approvalBody(await sql(inst, q, "m2-analyst"));
    await callTool(inst, "deny_query", { approval_id: a.approval_id, reason: "not needed" }, "m2-admin");
    expect(approvalBody(await sql(inst, q, "m2-analyst", a.approval_id)).reason).toMatch(/denied: not needed/);

    const b = approvalBody(await sql(inst, q, "m2-analyst"));
    expect((await callTool(inst, "deny_query", { approval_id: b.approval_id }, "m2-analyst")).isError).toBeUndefined();
    // Another analyst cannot deny someone else's request.
    const c = approvalBody(await sql(inst, q, "m2-analyst"));
    expect((await callTool(inst, "deny_query", { approval_id: c.approval_id }, "m2-analyst-2")).content[0].text).toMatch(
      /approval rights/
    );
  });

  it("expires approvals", async () => {
    const { inst } = gateway();
    const q = "SELECT COUNT(*) AS n FROM api_usage";
    const a = approvalBody(await sql(inst, q, "m2-analyst"));
    await callTool(inst, "approve_query", { approval_id: a.approval_id }, "m2-admin");
    clockMs += 301_000;
    expect(approvalBody(await sql(inst, q, "m2-analyst", a.approval_id)).reason).toMatch(/expired/);
  });

  it("binds template approvals to the parameters", async () => {
    const { inst } = gateway();
    const call = (endpoint: string, approval_id?: string) =>
      callTool(inst, "usage_by_endpoint", { endpoint, ...(approval_id ? { approval_id } : {}) }, "m2-analyst");
    const a = approvalBody(await call("/v1/query"));
    expect(a.level).toBe("second_person");
    await callTool(inst, "approve_query", { approval_id: a.approval_id }, "m2-admin");
    expect(approvalBody(await call("/v1/other", a.approval_id)).reason).toMatch(/different request/);
    expect((await call("/v1/query", a.approval_id)).isError).toBeUndefined();
  });

  it("break-glass skips approval for the person's own queries only, once at a time, with a reason", async () => {
    const { inst, audit } = gateway();
    const tools = async (key: string) =>
      ((await (await import("./helpers/local-oauth.js")).rpc(inst, "tools/list", {}, key)).result.tools as any[]).map(
        (t) => t.name
      );
    expect(await tools("m2-analyst")).not.toContain("break_glass");
    expect(await tools("m2-admin")).toContain("break_glass");

    expect((await callTool(inst, "break_glass", { reason: "short" }, "m2-admin")).content[0].text).toMatch(/at least 15/);
    const on = await callTool(inst, "break_glass", { reason: "Incident 1234: billing outage", ttl_seconds: 120 }, "m2-admin");
    expect(on.isError).toBeUndefined();
    expect((await callTool(inst, "break_glass", { reason: "Incident 1234: billing outage" }, "m2-admin")).content[0].text).toMatch(
      /already active/
    );

    const q = "SELECT COUNT(*) AS n FROM api_usage";
    expect((await sql(inst, q, "m2-admin")).isError).toBeUndefined();
    // Not for other people.
    expect(approvalBody(await sql(inst, q, "m2-analyst")).kind).toBe("ApprovalRequired");
    expect(audit.getEntries(50).filter((e) => e.status === "BREAK_GLASS").length).toBe(2);

    clockMs += 121_000;
    expect(approvalBody(await sql(inst, q, "m2-admin")).kind).toBe("ApprovalRequired");
  });

  it("refuses API-key approvers unless the policy allows them", async () => {
    const { inst } = gateway(
      policyDoc({
        approvals: {
          rules: [{ name: "usage", level: "second_person", when: { tables: ["api_usage"] } }],
        },
      })
    );
    const a = approvalBody(await sql(inst, "SELECT COUNT(*) AS n FROM api_usage", "m2-analyst"));
    expect((await callTool(inst, "approve_query", { approval_id: a.approval_id }, "m2-admin")).content[0].text).toMatch(
      /OAuth sign-in/
    );
  });
});

describe("approver checks with OAuth tokens", () => {
  let oauth: LocalOAuth;
  let inst: SecureMcpServerInstance;
  const nowS = () => Math.floor(Date.now() / 1000);

  beforeAll(async () => {
    oauth = await startLocalOAuth();
    inst = createSecureMcpServer({
      oauth: oauth.provider(),
      audit: new AuditLogger({ enablePersistence: false }),
      policy: resolve(
        policyDoc({
          approvals: {
            rules: [{ name: "usage", level: "user_step_up", when: { tables: ["api_usage"] } }],
            approver_clients: ["console"],
            max_auth_age_seconds: 300,
          },
          agent_identity: { direct_clients: ["console"] },
          agents: { claude: {} },
        })
      ),
    });
  });
  afterAll(async () => {
    await inst.closeResources();
    await inst.engine.close();
    await oauth.close();
  });

  const alice = (claims: Record<string, unknown>) =>
    oauth.sign({ sub: "alice", email: "alice@example.com", groups: ["db-analysts"], ...claims });

  it("a step-up request is approved by the person from their own app after a fresh sign-in", async () => {
    const q = "SELECT COUNT(*) AS n FROM api_usage";
    const viaAgent = alice({ azp: "claude" });
    const req = approvalBody(await callTool(inst, "execute_analytical_sql", { query: q }, viaAgent));
    expect(req.level).toBe("user_step_up");

    // The agent cannot approve (its grant has no approval tools at all).
    expect((await callTool(inst, "approve_query", { approval_id: req.approval_id }, viaAgent)).isError).toBe(true);
    // A delegated token through the console is refused.
    const delegated = await callTool(
      inst,
      "approve_query",
      { approval_id: req.approval_id },
      alice({ azp: "console", act: { sub: "claude" }, auth_time: nowS() })
    );
    expect(delegated.isError).toBe(true);
    // A stale sign-in is refused.
    const stale = await callTool(
      inst,
      "approve_query",
      { approval_id: req.approval_id },
      alice({ azp: "console", auth_time: nowS() - 3600 })
    );
    expect(stale.content[0].text).toMatch(/Sign in again/);
    // Fresh sign-in from the console: approved.
    const ok = await callTool(
      inst,
      "approve_query",
      { approval_id: req.approval_id },
      alice({ azp: "console", auth_time: nowS() })
    );
    expect(ok.isError).toBeUndefined();

    const run = await callTool(inst, "execute_analytical_sql", { query: q, approval_id: req.approval_id }, viaAgent);
    expect(run.isError).toBeUndefined();
  });
});
