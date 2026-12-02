/**
 * Phase 3A A5: read-only activity view in the web console (/approvals/activity).
 * Same sign-in and session as the approval page; only people whose role may read the
 * audit log (can_read_audit) get in; tenant-bound viewers see only their tenant; every
 * view is audited; nothing is written to the database.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { resolvePolicyObject } from "../src/policy/loader.js";
import { createSecureMcpServer, type SecureMcpServerInstance } from "../src/index.js";
import { AuditLogger } from "../src/database/audit.js";
import type { ApprovalPageConfig } from "../src/security/approval-page.js";
import {
  filterEntries,
  outcomeOf,
  parseActivityFilters,
  renderActivity,
  summarize,
  type ActivityData,
} from "../src/security/console-activity.js";
import type { AuditLogEntry } from "../src/types.js";
import { callTool, startLocalOAuth, type LocalOAuth } from "./helpers/local-oauth.js";

const PAGE_CLIENT = "approvals-page";
const PAGE_SECRET = "page-test-secret";
const ORIGIN = "http://localhost";
const nowS = () => Math.floor(Date.now() / 1000);

function entry(over: Partial<AuditLogEntry>): AuditLogEntry {
  return {
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    principal: "alice@example.com",
    role: "analyst",
    query: "SELECT 1",
    status: "SUCCESS",
    ...over,
  };
}

describe("activity view functions", () => {
  const entries: AuditLogEntry[] = [
    entry({ status: "BLOCKED_AST", tenantId: "t_a", tool: "execute_analytical_sql", reason: "PII column" }),
    entry({ status: "PENDING_APPROVAL", tenantId: "t_a", ruleFired: "pay_rule" }),
    entry({ status: "SUCCESS", tenantId: "t_b", principal: "carol@example.com", rowCount: 5, agentId: "claude" }),
    entry({ status: "DENIED_APPROVAL", tenantId: "t_a" }),
    entry({ status: "SUCCESS", tool: "console:activity", principal: "root@example.com", role: "admin" }),
    entry({ status: "ROTATION_ANCHOR", principal: "system", role: "system" }),
  ];

  it("groups statuses into outcomes", () => {
    expect(outcomeOf("SUCCESS")).toBe("allowed");
    expect(outcomeOf("APPROVED")).toBe("allowed");
    expect(outcomeOf("BLOCKED_RATE_LIMIT")).toBe("blocked");
    expect(outcomeOf("DENIED_APPROVAL")).toBe("blocked");
    expect(outcomeOf("PENDING_APPROVAL")).toBe("held");
    expect(outcomeOf("TIMEOUT")).toBe("error");
  });

  it("summarizes calls, leaving out console views and log rotation", () => {
    const s = summarize(entries);
    expect(s).toMatchObject({ total: 4, allowed: 1, blocked: 2, held: 1, people: 2, agents: 1 });
    expect(s.tenants[0]).toEqual(["t_a", 3]);
  });

  it("filters by outcome, person, tenant and tool", () => {
    expect(filterEntries(entries, { view: "blocked" }).map((e) => e.status)).toEqual(["BLOCKED_AST", "DENIED_APPROVAL"]);
    expect(filterEntries(entries, { view: "approvals" })).toHaveLength(2);
    expect(filterEntries(entries, { view: "all", principal: "CAROL" })).toHaveLength(1);
    expect(filterEntries(entries, { view: "all", tenant: "t_b" })).toHaveLength(1);
    expect(filterEntries(entries, { view: "all", tool: "console" })).toHaveLength(1);
    expect(filterEntries(entries, { view: "all" })).toHaveLength(5); // rotation anchor hidden
  });

  it("parses filters defensively", () => {
    expect(parseActivityFilters(new URLSearchParams("view=evil&principal=%20&tenant=x"))).toEqual({ view: "all", tenant: "x" });
    expect(parseActivityFilters(new URLSearchParams(`tool=${"a".repeat(500)}`)).tool).toHaveLength(200);
  });

  it("escapes everything that comes from the audit log", () => {
    const data: ActivityData = {
      entries: [
        entry({
          status: "BLOCKED_AST",
          principal: `<img src=x onerror=alert(1)>`,
          query: `SELECT '<script>alert(1)</script>'`,
          reason: `"><script>bad()</script>`,
          tenantId: "<b>t</b>",
        }),
      ],
      source: "memory",
      chain: null,
      generatedAt: new Date().toISOString(),
    };
    const out = renderActivity(data, { view: "all" });
    expect(out).not.toMatch(/<script>|<img|<b>t<\/b>/);
    expect(out).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    const withFilter = renderActivity(data, { view: "all", principal: `"><script>x()</script>` });
    expect(withFilter).not.toMatch(/<script>/);
    expect(withFilter).toContain('value="&quot;&gt;&lt;script&gt;x()&lt;/script&gt;"');
  });
});

describe("console activity end to end", () => {
  let oauth: LocalOAuth;
  let inst: SecureMcpServerInstance;
  let dir: string;
  const codes = new Map<string, { challenge: string; redirectUri: string; claims: Record<string, unknown> }>();

  const fakeTokenEndpoint: typeof fetch = async (_url, init) => {
    const body = new URLSearchParams(String(init?.body ?? ""));
    const entry = codes.get(body.get("code") ?? "");
    const challenge = crypto.createHash("sha256").update(body.get("code_verifier") ?? "").digest("base64url");
    if (!entry || entry.challenge !== challenge || entry.redirectUri !== body.get("redirect_uri")) {
      return new Response(JSON.stringify({ error: "invalid_grant" }), { status: 400 });
    }
    codes.delete(body.get("code")!);
    return Response.json({ access_token: oauth.sign({ azp: PAGE_CLIENT, auth_time: nowS(), ...entry.claims }) });
  };

  beforeAll(async () => {
    oauth = await startLocalOAuth();
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "mcpsdb-console-"));
    const pageConfig: ApprovalPageConfig = {
      pageUrl: new URL(`${ORIGIN}/approvals`),
      clientId: PAGE_CLIENT,
      clientSecret: PAGE_SECRET,
      sessionKey: crypto.randomBytes(32),
      scopes: "openid",
    };
    inst = createSecureMcpServer({
      oauth: oauth.provider(),
      audit: new AuditLogger({ enablePersistence: true, logFilePath: path.join(dir, "audit.jsonl"), hmacKey: "console-test-hmac-key" }),
      policy: resolvePolicyObject(
        {
          version: 1,
          roles: {
            public_viewer: { tables: ["customers"] },
            analyst: { tables: ["customers"] },
            admin: { tables: ["customers", "api_usage"], can_approve: true },
          },
          approvals: {
            rules: [{ name: "usage_second_person", level: "second_person", when: { tables: ["api_usage"] } }],
            approver_clients: [PAGE_CLIENT],
          },
        },
        process.cwd()
      ),
      approvalPage: pageConfig,
      approvalPageFetch: fakeTokenEndpoint,
    });
  });
  afterAll(async () => {
    await inst.closeResources();
    await inst.engine.close();
    await oauth.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  const page = (p: string, init: RequestInit = {}) => inst.server.fetch(new Request(`${ORIGIN}${p}`, init));
  const cookieHeader = (res: Response) =>
    res.headers
      .getSetCookie()
      .map((sc) => sc.split(";")[0])
      .join("; ");

  async function signIn(claims: Record<string, unknown>): Promise<{ cookie: string; landing: string }> {
    const start = await page("/approvals/login?next=activity");
    const authorize = new URL(start.headers.get("location")!);
    const code = crypto.randomBytes(16).toString("hex");
    codes.set(code, {
      challenge: authorize.searchParams.get("code_challenge")!,
      redirectUri: authorize.searchParams.get("redirect_uri")!,
      claims,
    });
    const cb = await page(`/approvals/callback?code=${code}&state=${authorize.searchParams.get("state")}`, {
      headers: { cookie: cookieHeader(start) },
    });
    expect(cb.status).toBe(303);
    const session = cb.headers.getSetCookie().find((sc) => sc.startsWith("mcpsdb_approval_session="))!.split(";")[0];
    return { cookie: session, landing: cb.headers.get("location")! };
  }

  const admin = { sub: "root", email: "root@example.com", groups: ["db-admins"] };
  const analyst = { sub: "alice", email: "alice@example.com", groups: ["db-analysts"] };
  const aliceToken = () => oauth.sign({ ...analyst, azp: "console", tenant_id: "t_acme" });

  it("asks people to sign in, then brings them back to the activity view", async () => {
    const res = await page("/approvals/activity");
    expect(res.status).toBe(200);
    expect(await res.text()).toContain('href="/approvals/login?next=activity"');
    expect((await signIn(admin)).landing).toBe("/approvals/activity");
  });

  it("/admin points at the activity view", async () => {
    const res = await page("/admin");
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("/approvals/activity");
  });

  it("shows an auditor what was allowed, held and blocked, with the audit chain verified", async () => {
    await callTool(inst, "execute_analytical_sql", { query: "SELECT name FROM customers LIMIT 3" }, aliceToken());
    await callTool(inst, "execute_analytical_sql", { query: "SELECT billing_email FROM customers -- <script>x</script>" }, aliceToken());
    const { cookie } = await signIn(admin);
    const res = await page("/approvals/activity", { headers: { cookie } });
    expect(res.status).toBe(200);
    expect(res.headers.get("content-security-policy")).not.toContain("unsafe-inline");
    expect(res.headers.get("cache-control")).toBe("no-store");
    const html = await res.text();
    expect(html).toContain("alice@example.com");
    expect(html).toContain("Blocked: query check");
    expect(html).toContain("Allowed");
    expect(html).toContain("Intact");
    expect(html).not.toContain("<script>x</script>");
    expect(html).toMatch(/href="\/approvals\/activity" class="current">Activity/);

    const blocked = await (await page("/approvals/activity?view=blocked", { headers: { cookie } })).text();
    const tbody = blocked.slice(blocked.indexOf("<tbody>"));
    expect(tbody).toContain("Blocked: query check");
    expect(tbody).not.toContain(">Allowed<");
  });

  it("refuses roles that cannot read the audit log, hides the tab, and records the refusal", async () => {
    const { cookie } = await signIn(analyst);
    const list = await (await page("/approvals", { headers: { cookie } })).text();
    expect(list).not.toContain(">Activity</a>");
    const res = await page("/approvals/activity", { headers: { cookie } });
    expect(res.status).toBe(403);
    expect(await res.text()).toContain("cannot read the audit log");
    const recent = inst.audit.getEntries(5);
    expect(recent.some((e) => e.tool === "console:activity" && e.status === "BLOCKED_RBAC")).toBe(true);
  });

  it("records each view in the audit log", async () => {
    const { cookie } = await signIn(admin);
    await page("/approvals/activity?view=blocked&tenant=t_acme", { headers: { cookie } });
    const view = inst.audit.getEntries(5).find((e) => e.tool === "console:activity" && e.status === "SUCCESS");
    expect(view?.principal).toBe("root@example.com");
    expect(view?.query).toContain("view=blocked");
  });

  it("shows a tenant-bound auditor only their tenant's events", async () => {
    const { cookie } = await signIn({ ...admin, sub: "acme-auditor", email: "auditor@acme.example", tenant_id: "t_acme" });
    const html = await (await page("/approvals/activity", { headers: { cookie } })).text();
    expect(html).toContain("You see events for tenant <strong>t_acme</strong> only.");
    const body = html.slice(html.indexOf("<tbody>"));
    expect(body).toContain("alice@example.com");
    expect(body).not.toContain("root@example.com");
  });
});
