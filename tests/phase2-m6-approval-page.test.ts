/**
 * Phase 2 follow-up: web approval page (/approvals).
 *
 * A fake identity provider (local JWKS signer plus a stubbed token endpoint)
 * drives the full authorization-code + PKCE sign-in, then the page lists and
 * decides requests through the same checks as approve_query / deny_query.
 */
import crypto from "node:crypto";
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { resolvePolicyObject } from "../src/policy/loader.js";
import { createSecureMcpServer, type SecureMcpServerInstance } from "../src/index.js";
import { AuditLogger } from "../src/database/audit.js";
import {
  escapeHtml,
  PageKeys,
  readApprovalPageConfigFromEnv,
  readExtraAuthParams,
  type ApprovalPageConfig,
} from "../src/security/approval-page.js";
import { approvalBody, callTool, startLocalOAuth, type LocalOAuth } from "./helpers/local-oauth.js";

const resolve = (doc: unknown) => resolvePolicyObject(doc, process.cwd());
const PAGE_CLIENT = "approvals-page";
const PAGE_SECRET = "page-test-secret";
const ORIGIN = "http://localhost";
const KEY = crypto.randomBytes(32);
const nowS = () => Math.floor(Date.now() / 1000);

function policyDoc(overrides: Record<string, unknown> = {}) {
  return {
    version: 1,
    roles: {
      public_viewer: { tables: ["customers"] },
      analyst: { tables: ["customers", "api_usage"] },
      admin: { tables: ["customers", "api_usage"], can_approve: true },
    },
    approvals: {
      rules: [{ name: "usage_second_person", level: "second_person", when: { tables: ["api_usage"] } }],
      approver_clients: [PAGE_CLIENT, "console"],
      max_auth_age_seconds: 300,
    },
    agent_identity: { direct_clients: ["console", PAGE_CLIENT] },
    agents: { claude: {} },
    ...overrides,
  };
}

const pageConfig = (over: Partial<ApprovalPageConfig> = {}): ApprovalPageConfig => ({
  pageUrl: new URL(`${ORIGIN}/approvals`),
  clientId: PAGE_CLIENT,
  clientSecret: PAGE_SECRET,
  sessionKey: KEY,
  scopes: "openid",
  ...over,
});

function setCookies(res: Response): Record<string, string> {
  const out: Record<string, string> = {};
  for (const sc of res.headers.getSetCookie()) {
    const [pair] = sc.split(";");
    const i = pair.indexOf("=");
    out[pair.slice(0, i)] = pair.slice(i + 1);
  }
  return out;
}

describe("approval page settings", () => {
  const env = {
    MCP_SECURE_DB_APPROVAL_PAGE_URL: "https://gw.example.com/approvals/",
    MCP_SECURE_DB_APPROVAL_CLIENT_ID: PAGE_CLIENT,
    MCP_SECURE_DB_APPROVAL_SESSION_KEY: "ab".repeat(32),
  };

  it("is off unless the page URL is set, and reads the rest when it is", () => {
    expect(readApprovalPageConfigFromEnv({})).toBeNull();
    const c = readApprovalPageConfigFromEnv(env)!;
    expect(c.pageUrl.toString()).toBe("https://gw.example.com/approvals");
    expect(c.sessionKey.length).toBe(32);
    expect(c.scopes).toBe("openid");
  });

  it.each([
    ["plain http off localhost", { MCP_SECURE_DB_APPROVAL_PAGE_URL: "http://gw.example.com/approvals" }, /https/],
    ["another path", { MCP_SECURE_DB_APPROVAL_PAGE_URL: "https://gw.example.com/admin" }, /end in \/approvals/],
    ["a query string", { MCP_SECURE_DB_APPROVAL_PAGE_URL: "https://gw.example.com/approvals?x=1" }, /query/],
    ["no client id", { MCP_SECURE_DB_APPROVAL_CLIENT_ID: "" }, /CLIENT_ID/],
    ["a short session key", { MCP_SECURE_DB_APPROVAL_SESSION_KEY: "short" }, /32 bytes/],
  ])("refuses %s", (_l, over, error) => {
    expect(() => readApprovalPageConfigFromEnv({ ...env, ...over })).toThrow(error);
  });

  it("accepts extra authorization parameters but not the flow's own", () => {
    expect(readExtraAuthParams({ MCP_SECURE_DB_APPROVAL_AUTH_PARAMS: '{"audience":"api://db"}' })).toEqual({
      audience: "api://db",
    });
    expect(() => readExtraAuthParams({ MCP_SECURE_DB_APPROVAL_AUTH_PARAMS: '{"redirect_uri":"https://evil"}' })).toThrow(
      /cannot set/
    );
  });

  it("seals cookies per purpose and rejects tampering; CSRF tokens are bound to the session", () => {
    const keys = new PageKeys(KEY);
    const sealed = keys.seal("session", { at: "tok", exp: 1 });
    expect(keys.open("session", sealed)).toEqual({ at: "tok", exp: 1 });
    expect(keys.open("login", sealed)).toBeNull();
    const flipped = Buffer.from(sealed, "base64url");
    flipped[flipped.length - 1] ^= 1;
    expect(keys.open("session", flipped.toString("base64url"))).toBeNull();
    expect(new PageKeys(crypto.randomBytes(32)).open("session", sealed)).toBeNull();
    expect(keys.csrfValid("tok", keys.csrfFor("tok"))).toBe(true);
    expect(keys.csrfValid("other", keys.csrfFor("tok"))).toBe(false);
    expect(escapeHtml(`<script>"x"</script>`)).toBe("&lt;script&gt;&quot;x&quot;&lt;/script&gt;");
  });
});

describe("approval page startup checks", () => {
  let oauth: LocalOAuth;
  beforeAll(async () => {
    oauth = await startLocalOAuth();
  });
  afterAll(async () => {
    await oauth.close();
  });
  const make = (doc: unknown, withOauth = true) =>
    createSecureMcpServer({
      oauth: withOauth ? oauth.provider() : null,
      audit: new AuditLogger({ enablePersistence: false }),
      policy: resolve(doc),
      approvalPage: pageConfig(),
    });

  it.each([
    ["no OAuth", policyDoc(), false, /needs OAuth/],
    ["no approval rules", policyDoc({ approvals: undefined }), true, /approval rules/],
    [
      "a page client that is not an approver client",
      policyDoc({ approvals: { rules: [{ name: "any_query", level: "confirm" }], approver_clients: ["console"] } }),
      true,
      /approver_clients/,
    ],
    [
      "a page client that would be read as an agent",
      policyDoc({ agent_identity: { direct_clients: ["console"] } }),
      true,
      /direct_clients/,
    ],
  ])("refuses to start with %s", (_l, doc, withOauth, error) => {
    expect(() => make(doc, withOauth)).toThrow(error);
  });
});

describe("approval page end to end", () => {
  let oauth: LocalOAuth;
  let inst: SecureMcpServerInstance;
  /** Codes issued by the fake IdP: code -> what the token endpoint must see. */
  const codes = new Map<string, { challenge: string; redirectUri: string; claims: Record<string, unknown> }>();
  const tokenRequests: URLSearchParams[] = [];

  const fakeTokenEndpoint: typeof fetch = async (_url, init) => {
    const body = new URLSearchParams(String(init?.body ?? ""));
    tokenRequests.push(body);
    const auth = new Headers(init?.headers).get("authorization") ?? "";
    const expectedAuth = `Basic ${Buffer.from(`${PAGE_CLIENT}:${PAGE_SECRET}`).toString("base64")}`;
    const entry = codes.get(body.get("code") ?? "");
    const verifier = body.get("code_verifier") ?? "";
    const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
    if (
      auth !== expectedAuth ||
      !entry ||
      entry.challenge !== challenge ||
      entry.redirectUri !== body.get("redirect_uri") ||
      body.get("grant_type") !== "authorization_code"
    ) {
      return new Response(JSON.stringify({ error: "invalid_grant" }), { status: 400 });
    }
    codes.delete(body.get("code")!);
    return Response.json({ access_token: oauth.sign({ azp: PAGE_CLIENT, auth_time: nowS(), ...entry.claims }) });
  };

  beforeAll(async () => {
    oauth = await startLocalOAuth();
    inst = createSecureMcpServer({
      oauth: oauth.provider(),
      audit: new AuditLogger({ enablePersistence: false }),
      policy: resolve(policyDoc()),
      approvalPage: pageConfig(),
      approvalPageFetch: fakeTokenEndpoint,
    });
  });
  afterAll(async () => {
    await inst.closeResources();
    await inst.engine.close();
    await oauth.close();
  });

  const page = (path: string, init: RequestInit = {}) => inst.server.fetch(new Request(`${ORIGIN}${path}`, init));

  /** Runs the whole sign-in as the browser and IdP would; returns the session cookie header. */
  async function signIn(claims: Record<string, unknown>, focusId?: string): Promise<string> {
    const start = await page(`/approvals/login${focusId ? `?id=${focusId}` : ""}`);
    expect(start.status).toBe(302);
    const authorize = new URL(start.headers.get("location")!);
    expect(`${authorize.origin}${authorize.pathname}`).toBe(`${oauth.issuer}/authorize`);
    expect(authorize.searchParams.get("client_id")).toBe(PAGE_CLIENT);
    expect(authorize.searchParams.get("code_challenge_method")).toBe("S256");
    expect(authorize.searchParams.get("max_age")).toBe("300");
    const loginCookies = setCookies(start);
    const code = crypto.randomBytes(16).toString("hex");
    codes.set(code, {
      challenge: authorize.searchParams.get("code_challenge")!,
      redirectUri: authorize.searchParams.get("redirect_uri")!,
      claims,
    });
    const cb = await page(`/approvals/callback?code=${code}&state=${authorize.searchParams.get("state")}`, {
      headers: { cookie: Object.entries(loginCookies).map(([k, v]) => `${k}=${v}`).join("; ") },
    });
    expect(cb.status).toBe(303);
    const session = setCookies(cb)["mcpsdb_approval_session"];
    expect(session).toBeTruthy();
    return `mcpsdb_approval_session=${session}`;
  }

  const listHtml = async (cookie: string, query = "") => (await page(`/approvals${query}`, { headers: { cookie } })).text();
  const csrfOf = (htmlText: string) => /name="csrf" value="([^"]+)"/.exec(htmlText)![1];
  const decideForm = (cookie: string, fields: Record<string, string>, headers: Record<string, string> = { origin: ORIGIN }) =>
    page("/approvals/decide", {
      method: "POST",
      headers: { cookie, "content-type": "application/x-www-form-urlencoded", ...headers },
      body: new URLSearchParams(fields).toString(),
    });

  const alice = (claims: Record<string, unknown> = {}) =>
    oauth.sign({ sub: "alice", email: "alice@example.com", groups: ["db-analysts"], azp: "console", ...claims });
  const bobClaims = { sub: "bob", email: "bob@example.com", groups: ["db-admins"] };

  async function holdQuery(query: string) {
    const body = approvalBody(await callTool(inst, "execute_analytical_sql", { query }, alice()));
    expect(body.kind).toBe("ApprovalRequired");
    return body;
  }

  it("shows a sign-in page with strict security headers when signed out", async () => {
    const res = await page("/approvals");
    expect(res.status).toBe(200);
    const text = await res.text();
    expect(text).toContain('href="/approvals/login"');
    const csp = res.headers.get("content-security-policy")!;
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).not.toContain("unsafe-inline");
    expect(res.headers.get("cache-control")).toBe("no-store");
    // same-origin, not no-referrer: browsers send `Origin: null` on form posts under
    // no-referrer, which the page's own origin check refuses (found in a real browser).
    expect(res.headers.get("referrer-policy")).toBe("same-origin");
  });

  it("links held requests to the page; a second person approves there and the retry runs once", async () => {
    const q = "SELECT endpoint, COUNT(*) AS n FROM api_usage WHERE endpoint <> '<script>alert(1)</script>' GROUP BY endpoint";
    const req = await holdQuery(q);
    expect(req.level).toBe("second_person");
    expect(req.approval_url).toBe(`${ORIGIN}/approvals?id=${req.approval_id}`);
    expect(req.next_step).toMatch(/approval page/);

    const bob = await signIn(bobClaims, req.approval_id);
    // The token request carried the PKCE verifier and the client's own credentials.
    expect(tokenRequests.at(-1)!.get("code_verifier")).toBeTruthy();
    const list = await listHtml(bob, `?id=${req.approval_id}`);
    expect(list).toContain(req.approval_id);
    expect(list).toContain("alice@example.com");
    expect(list).not.toContain("<script>alert(1)</script>");
    expect(list).toContain("&lt;script&gt;");

    const res = await decideForm(bob, { csrf: csrfOf(list), approval_id: req.approval_id, decision: "approve", reason: "checked" });
    expect(res.status).toBe(200);
    expect(await res.text()).toContain(`Approved ${req.approval_id}`);

    const run = await callTool(inst, "execute_analytical_sql", { query: q, approval_id: req.approval_id }, alice());
    expect(run.isError).toBeUndefined();
    const again = await callTool(inst, "execute_analytical_sql", { query: q, approval_id: req.approval_id }, alice());
    expect(approvalBody(again).kind).toBe("ApprovalInvalid");
  });

  it("applies the same approver rules as approve_query: no self-approval, no stale sign-in", async () => {
    const req = await holdQuery("SELECT COUNT(*) AS n FROM api_usage");

    // The requester signs in to the page: no approve button, and a forced POST is refused.
    const aliceSession = await signIn({ sub: "alice", email: "alice@example.com", groups: ["db-analysts"] });
    const own = await listHtml(aliceSession);
    expect(own).toContain(req.approval_id);
    expect(own).toContain("A second person must approve");
    const forced = await decideForm(aliceSession, { csrf: csrfOf(own), approval_id: req.approval_id, decision: "approve" });
    expect(await forced.text()).toMatch(/Self-approval is not allowed/);

    // A sign-in older than max_auth_age_seconds is refused for decisions.
    const stale = await signIn({ ...bobClaims, auth_time: nowS() - 3600 });
    const staleList = await listHtml(stale);
    const res = await decideForm(stale, { csrf: csrfOf(staleList), approval_id: req.approval_id, decision: "approve" });
    expect(await res.text()).toMatch(/Sign in again/);

    // A delegated token (act) cannot decide either.
    const delegated = await signIn({ ...bobClaims, act: { sub: "claude" } });
    const dl = await listHtml(delegated);
    const viaAgent = await decideForm(delegated, { csrf: csrfOf(dl), approval_id: req.approval_id, decision: "approve" });
    expect(await viaAgent.text()).not.toContain(`Approved ${req.approval_id}`);

    // The requester may withdraw their own request.
    const withdraw = await decideForm(aliceSession, { csrf: csrfOf(own), approval_id: req.approval_id, decision: "deny" });
    expect(await withdraw.text()).toContain(`Denied ${req.approval_id}`);
  });

  it("refuses forms without the session's CSRF token or from another origin", async () => {
    const req = await holdQuery("SELECT SUM(request_count) AS t FROM api_usage");
    const bob = await signIn(bobClaims);
    const csrf = csrfOf(await listHtml(bob));
    const fields = { csrf, approval_id: req.approval_id, decision: "approve" };

    expect((await decideForm(bob, { ...fields, csrf: "forged" })).status).toBe(403);
    expect((await decideForm(bob, fields, { origin: "https://evil.example" })).status).toBe(403);
    // Sandboxed frames and no-referrer contexts send an opaque origin; never accept it.
    expect((await decideForm(bob, fields, { origin: "null" })).status).toBe(403);
    expect((await decideForm(bob, fields, {})).status).toBe(403);
    // Another session's CSRF token does not fit this session.
    const other = await signIn({ ...bobClaims, jti: "second-session" });
    expect((await decideForm(other, fields)).status).toBe(403);
    // Still pending after all of that.
    expect(await listHtml(bob)).toContain(req.approval_id);
  });

  it("rejects bad sign-ins: wrong state, tokens for another client, tampered sessions", async () => {
    const start = await page("/approvals/login");
    const cookies = setCookies(start);
    const cookieHeader = Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join("; ");
    const badState = await page("/approvals/callback?code=x&state=not-the-state", { headers: { cookie: cookieHeader } });
    expect(badState.status).toBe(400);
    expect(setCookies(badState)["mcpsdb_approval_session"]).toBeUndefined();

    // The IdP returns a token issued to some other client.
    const authorize = new URL(start.headers.get("location")!);
    const code = "wrong-client-code";
    codes.set(code, {
      challenge: authorize.searchParams.get("code_challenge")!,
      redirectUri: authorize.searchParams.get("redirect_uri")!,
      claims: { ...bobClaims, azp: "some-other-app" },
    });
    const wrong = await page(`/approvals/callback?code=${code}&state=${authorize.searchParams.get("state")}`, {
      headers: { cookie: cookieHeader },
    });
    expect(wrong.status).toBe(403);

    // A tampered session cookie is just a signed-out visitor.
    const bob = await signIn(bobClaims);
    const tampered = bob.slice(0, -2) + (bob.endsWith("A") ? "BB" : "AA");
    const res = await page("/approvals", { headers: { cookie: tampered } });
    expect(await res.text()).toContain("Sign in");
  });

  it("signs out by clearing the session cookie", async () => {
    const bob = await signIn(bobClaims);
    const csrf = csrfOf(await listHtml(bob));
    const res = await page("/approvals/logout", {
      method: "POST",
      headers: { cookie: bob, origin: ORIGIN, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ csrf }).toString(),
    });
    expect(res.status).toBe(303);
    expect(res.headers.getSetCookie().join(";")).toMatch(/mcpsdb_approval_session=;.*Max-Age=0/);
  });
});
