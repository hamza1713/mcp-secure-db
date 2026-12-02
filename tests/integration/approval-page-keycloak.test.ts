/**
 * Live web approval page against Keycloak 26.4 (docker/keycloak/realm-mcp.json):
 * alice's query is held for a second person; bob signs in to /approvals through
 * Keycloak's real login form (authorization code + PKCE, confidential client
 * mcp-approvals), approves it, and alice's retry runs. Needs KEYCLOAK_URL.
 */
import crypto from "node:crypto";
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { createSecureMcpServer, type SecureMcpServerInstance } from "../../src/index.js";
import { resolvePolicyObject } from "../../src/policy/loader.js";
import { AuditLogger } from "../../src/database/audit.js";

const kc = process.env.KEYCLOAK_URL?.replace(/\/+$/, "");
if (!kc && process.env.CI) {
  throw new Error("KEYCLOAK_URL must be set in CI");
}
const REALM = kc ? `${kc}/realms/mcp` : "";
const TOKEN_URL = `${REALM}/protocol/openid-connect/token`;
const ORIGIN = "http://localhost";

async function aliceToken(): Promise<string> {
  const res = await fetch(TOKEN_URL, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "password",
      client_id: "mcp-console",
      client_secret: "test-console-secret",
      username: "alice",
      password: "alice-test-password",
      scope: "openid",
    }),
  });
  const body = (await res.json()) as { access_token?: string; error?: string };
  if (!body.access_token) throw new Error(`Keycloak token request failed: ${body.error}`);
  return body.access_token;
}

/** Tiny cookie jar for the Keycloak login pages. */
class Jar {
  private readonly cookies = new Map<string, string>();
  take(res: Response) {
    for (const sc of res.headers.getSetCookie()) {
      const [pair] = sc.split(";");
      const i = pair.indexOf("=");
      const name = pair.slice(0, i).trim();
      const value = pair.slice(i + 1).trim();
      if (value) this.cookies.set(name, value);
      else this.cookies.delete(name);
    }
  }
  header() {
    return [...this.cookies].map(([k, v]) => `${k}=${v}`).join("; ");
  }
}

describe.skipIf(!kc)("Live approval page with Keycloak", () => {
  let gw: SecureMcpServerInstance;
  const saved: Record<string, string | undefined> = {};

  beforeAll(() => {
    const env: Record<string, string> = {
      MCP_SECURE_DB_OAUTH_ISSUER: REALM,
      MCP_SECURE_DB_OAUTH_JWKS_URL: `${REALM}/protocol/openid-connect/certs`,
      MCP_SECURE_DB_OAUTH_AUTHORIZATION_ENDPOINT: `${REALM}/protocol/openid-connect/auth`,
      MCP_SECURE_DB_OAUTH_TOKEN_ENDPOINT: TOKEN_URL,
      MCP_SECURE_DB_OAUTH_AUDIENCE: "mcp-secure-db-api",
      MCP_SECURE_DB_OAUTH_RESOURCE_URL: `${ORIGIN}/mcp`,
      MCP_SECURE_DB_OAUTH_ROLE_CLAIM: "roles",
      MCP_SECURE_DB_OAUTH_ROLE_MAP: JSON.stringify({ "db-analysts": "analyst", "db-admins": "admin" }),
    };
    for (const [k, v] of Object.entries(env)) {
      saved[k] = process.env[k];
      process.env[k] = v;
    }
    gw = createSecureMcpServer({
      audit: new AuditLogger({ enablePersistence: false }),
      policy: resolvePolicyObject(
        {
          version: 1,
          roles: {
            public_viewer: { tables: [] },
            analyst: { tables: ["customers", "api_usage"] },
            admin: { tables: ["customers", "api_usage"], can_approve: true },
          },
          approvals: {
            rules: [{ name: "usage_second_person", level: "second_person", when: { tables: ["api_usage"] } }],
            approver_clients: ["mcp-approvals"],
            max_auth_age_seconds: 300,
          },
        },
        process.cwd()
      ),
      approvalPage: {
        pageUrl: new URL(`${ORIGIN}/approvals`),
        clientId: "mcp-approvals",
        clientSecret: "test-approvals-secret",
        sessionKey: crypto.randomBytes(32),
        scopes: "openid",
      },
    });
  });

  afterAll(async () => {
    await gw?.closeResources();
    await gw?.engine.close();
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });

  const page = (path: string, init: RequestInit = {}) => gw.server.fetch(new Request(`${ORIGIN}${path}`, init));

  async function callTool(name: string, args: object, bearer: string) {
    const res = await gw.server.fetch(
      new Request(`${ORIGIN}/mcp`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
          authorization: `Bearer ${bearer}`,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
      })
    );
    const text = await res.text();
    const line = text.trim().startsWith("{")
      ? text
      : text.split(/\r?\n/).filter((l) => l.startsWith("data:")).pop()!.slice(5);
    return JSON.parse(line).result as { isError?: boolean; content: Array<{ text: string }> };
  }

  /** Signs bob in through Keycloak's own login form; returns the page session cookie. */
  async function signInAsBob(): Promise<string> {
    const start = await page("/approvals/login");
    expect(start.status).toBe(302);
    const pageJar = new Jar();
    pageJar.take(start);

    const kcJar = new Jar();
    const loginPage = await fetch(start.headers.get("location")!, { redirect: "manual" });
    kcJar.take(loginPage);
    const html = await loginPage.text();
    const action = /<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"/.exec(html)?.[1];
    expect(action, "Keycloak login form").toBeTruthy();

    const submitted = await fetch(action!.replace(/&amp;/g, "&"), {
      method: "POST",
      redirect: "manual",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: kcJar.header() },
      body: new URLSearchParams({ username: "bob", password: "bob-test-password", credentialId: "" }),
    });
    expect(submitted.status).toBe(302);
    const callback = new URL(submitted.headers.get("location")!);
    expect(`${callback.origin}${callback.pathname}`).toBe(`${ORIGIN}/approvals/callback`);

    const done = await page(`${callback.pathname}${callback.search}`, { headers: { cookie: pageJar.header() } });
    expect(done.status, await done.clone().text()).toBe(303);
    pageJar.take(done);
    return pageJar.header();
  }

  it("bob approves alice's held query on the page after a real Keycloak sign-in; the retry runs once", async () => {
    const alice = await aliceToken();
    const query = "SELECT COUNT(*) AS n FROM api_usage";
    const held = await callTool("execute_analytical_sql", { query }, alice);
    expect(held.isError).toBe(true);
    const body = JSON.parse(held.content[0].text.slice(held.content[0].text.indexOf("{")));
    expect(body.level).toBe("second_person");
    expect(body.approval_url).toBe(`${ORIGIN}/approvals?id=${body.approval_id}`);

    const bob = await signInAsBob();
    const list = await (await page(`/approvals?id=${body.approval_id}`, { headers: { cookie: bob } })).text();
    expect(list).toContain(body.approval_id);
    expect(list).toContain("bob@demo.internal");
    const csrf = /name="csrf" value="([^"]+)"/.exec(list)![1];

    const decided = await page("/approvals/decide", {
      method: "POST",
      headers: { cookie: bob, origin: ORIGIN, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ csrf, approval_id: body.approval_id, decision: "approve" }).toString(),
    });
    expect(await decided.text()).toContain(`Approved ${body.approval_id}`);

    const run = await callTool("execute_analytical_sql", { query, approval_id: body.approval_id }, alice);
    expect(run.isError).toBeUndefined();
    const again = await callTool("execute_analytical_sql", { query, approval_id: body.approval_id }, alice);
    expect(again.content[0].text).toMatch(/ApprovalInvalid/);
  });
});
