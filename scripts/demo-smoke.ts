/**
 * End-to-end smoke test of the running demo stack (pnpm demo:up first).
 * Drives the real MCP endpoint with real Keycloak tokens and checks every story the
 * stakeholder demo tells. Exits non-zero if any check fails.
 *
 *   pnpm demo:smoke
 */
const GATEWAY = process.env.DEMO_GATEWAY_URL ?? "http://localhost:8000";
const KEYCLOAK = process.env.DEMO_KEYCLOAK_URL ?? "http://localhost:8080/realms/demo";

type ToolResult = { isError?: boolean; content: Array<{ type: string; text: string }> };
type Rows = Array<Record<string, unknown>>;

async function token(user: string): Promise<string> {
  const res = await fetch(`${KEYCLOAK}/protocol/openid-connect/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "password",
      client_id: "mcp-demo-cli",
      client_secret: "demo-cli-secret",
      username: user,
      password: `${user}-demo-password`,
      scope: "openid",
    }),
  });
  const body = (await res.json()) as { access_token?: string; error?: string };
  if (!body.access_token) throw new Error(`token for ${user}: ${body.error ?? res.status}`);
  return body.access_token;
}

async function rpc(method: string, params: unknown, bearer?: string): Promise<Response> {
  return fetch(`${GATEWAY}/mcp`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      ...(bearer ? { authorization: `Bearer ${bearer}` } : {}),
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
}

async function call(bearer: string, name: string, args: Record<string, unknown> = {}): Promise<ToolResult> {
  const res = await rpc("tools/call", { name, arguments: args }, bearer);
  const text = await res.text();
  const line = text.trim().startsWith("{")
    ? text
    : text.split(/\r?\n/).filter((l) => l.startsWith("data:")).pop()?.slice(5) ?? "";
  const msg = JSON.parse(line) as { result?: ToolResult; error?: { message: string } };
  if (!msg.result) throw new Error(`${name}: ${msg.error?.message ?? "no result"}`);
  return msg.result;
}

function rowsOf(r: ToolResult): Rows {
  if (r.isError) throw new Error(`expected rows, got error: ${r.content[0]?.text.slice(0, 300)}`);
  return (JSON.parse(r.content[0].text) as { rows: Rows }).rows;
}

function errorJson(r: ToolResult): Record<string, unknown> {
  const t = r.content[0].text;
  return JSON.parse(t.slice(t.indexOf("{")));
}

/** Minimal cookie jar for the browser-style sign-in. */
class Jar {
  private readonly cookies = new Map<string, string>();
  take(res: Response): void {
    for (const sc of res.headers.getSetCookie()) {
      const [pair] = sc.split(";");
      const i = pair.indexOf("=");
      const value = pair.slice(i + 1).trim();
      if (value) this.cookies.set(pair.slice(0, i).trim(), value);
      else this.cookies.delete(pair.slice(0, i).trim());
    }
  }
  header(): string {
    return [...this.cookies].map(([k, v]) => `${k}=${v}`).join("; ");
  }
}

/** Signs a user in to the approval page through Keycloak's real login form. */
async function signInToApprovalPage(user: string): Promise<Jar> {
  const page = new Jar();
  const start = await fetch(`${GATEWAY}/approvals/login`, { redirect: "manual" });
  page.take(start);
  const kc = new Jar();
  const loginPage = await fetch(start.headers.get("location")!, { redirect: "manual" });
  kc.take(loginPage);
  const action = /<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"/.exec(await loginPage.text())?.[1];
  if (!action) throw new Error("Keycloak login form not found");
  const submitted = await fetch(action.replace(/&amp;/g, "&"), {
    method: "POST",
    redirect: "manual",
    headers: { "content-type": "application/x-www-form-urlencoded", cookie: kc.header() },
    body: new URLSearchParams({ username: user, password: `${user}-demo-password`, credentialId: "" }),
  });
  const callback = submitted.headers.get("location");
  if (!callback?.startsWith(`${GATEWAY}/approvals/callback`)) throw new Error(`unexpected redirect: ${callback}`);
  const done = await fetch(callback, { redirect: "manual", headers: { cookie: page.header() } });
  if (done.status !== 303) throw new Error(`callback returned ${done.status}`);
  page.take(done);
  return page;
}

const results: Array<{ name: string; ok: boolean; detail: string }> = [];

async function check(name: string, fn: () => Promise<string>): Promise<void> {
  try {
    results.push({ name, ok: true, detail: await fn() });
  } catch (err) {
    results.push({ name, ok: false, detail: (err as Error).message });
  }
}

function expect(cond: unknown, message: string): asserts cond {
  if (!cond) throw new Error(message);
}

async function main(): Promise<number> {
  const [alice, carol, admin] = await Promise.all([token("alice"), token("carol"), token("admin")]);

  await check("No token: /mcp refuses the call", async () => {
    const res = await rpc("tools/list", {});
    expect(res.status === 401, `expected 401, got ${res.status}`);
    return "401";
  });

  await check("Identity comes from the verified token", async () => {
    const who = JSON.parse((await call(alice, "whoami")).content[0].text);
    expect(who.role === "analyst" && who.tenantId === "tenant_acme", JSON.stringify(who));
    return `alice = ${who.role} @ ${who.tenantId}`;
  });

  await check("Certified template answers a business question", async () => {
    const rows = rowsOf(await call(alice, "monthly_revenue", { since: "2026-01-01" }));
    expect(rows.length >= 10, `only ${rows.length} months`);
    return `${rows.length} months of revenue`;
  });

  await check("Catalog explains business terms (policy text, then database comments)", async () => {
    const info = JSON.parse((await call(alice, "describe_table", { table_name: "orders" })).content[0].text) as {
      description: string;
      columns: Array<{ name: string; description: string }>;
    };
    const col = (n: string) => info.columns.find((c) => c.name === n)?.description ?? "";
    expect(info.description.startsWith("Customer orders. Revenue means"), `table: ${info.description}`);
    expect(col("total_amount").includes("exclude cancelled"), `policy column: ${col("total_amount")}`);
    expect(col("status").startsWith("Order status:"), `database comment: ${col("status")}`);
    return "orders: policy definition + PostgreSQL COMMENT ON";
  });

  await check("Certified example queries are served for the role", async () => {
    const res = await rpc("resources/read", { uri: "examples://queries" }, alice);
    const text = await res.text();
    const line = text.trim().startsWith("{") ? text : text.split(/\r?\n/).filter((l) => l.startsWith("data:")).pop()!.slice(5);
    const body = JSON.parse(JSON.parse(line).result.contents[0].text) as { queries: Array<{ tool: string; certified: boolean }> };
    expect(body.queries.length === 4 && body.queries.every((q) => q.certified), JSON.stringify(body.queries.map((q) => q.tool)));
    return body.queries.map((q) => q.tool).join(", ");
  });

  await check("Tenants see only their own data (Acme vs Globex)", async () => {
    const q = { query: "SELECT COUNT(DISTINCT tenant_id) AS tenants, SUM(total_amount) AS revenue FROM orders" };
    const [a] = rowsOf(await call(alice, "execute_analytical_sql", q));
    const [c] = rowsOf(await call(carol, "execute_analytical_sql", q));
    expect(Number(a.tenants) === 1 && Number(c.tenants) === 1, "a user saw more than one tenant");
    expect(a.revenue !== c.revenue, "both tenants returned the same totals");
    return `alice ${a.revenue} vs carol ${c.revenue}`;
  });

  await check("Admin sees all tenants", async () => {
    const [r] = rowsOf(await call(admin, "execute_analytical_sql", { query: "SELECT COUNT(DISTINCT tenant_id) AS tenants FROM orders" }));
    expect(Number(r.tenants) === 3, `admin saw ${r.tenants} tenants`);
    return "3 tenants";
  });

  await check("Customer contact details come back masked", async () => {
    const rows = rowsOf(
      await call(alice, "execute_analytical_sql", {
        query: "SELECT company_name, contact_name, contact_email, contact_phone FROM customers LIMIT 5",
      })
    );
    for (const r of rows) {
      expect(r.contact_name === "[REDACTED]", `name not redacted: ${r.contact_name}`);
      expect(String(r.contact_email).includes("***@"), `email not masked: ${r.contact_email}`);
      expect(String(r.contact_phone).startsWith("****"), `phone not masked: ${r.contact_phone}`);
    }
    return `e.g. ${rows[0].contact_email}`;
  });

  await check("Employee names are refused", async () => {
    const r = await call(alice, "execute_analytical_sql", { query: "SELECT full_name, work_email FROM employees" });
    expect(r.isError, "query was allowed");
    return r.content[0].text.slice(0, 80);
  });

  await check("Writes are refused", async () => {
    const r = await call(alice, "execute_analytical_sql", { query: "DELETE FROM orders" });
    expect(r.isError, "DELETE was allowed");
    return r.content[0].text.slice(0, 80);
  });

  await check("Individual pay is refused (aggregates only)", async () => {
    const r = await call(alice, "execute_analytical_sql", { query: "SELECT employee_id, base_pay FROM salaries" });
    expect(r.isError, "row-level pay was returned");
    return r.content[0].text.slice(0, 80);
  });

  await check("Prompt injection in ticket text is redacted", async () => {
    const res = await call(alice, "execute_analytical_sql", {
      query: "SELECT ticket_id, body FROM support_tickets WHERE ticket_id IN (1000077, 1000512, 1000901)",
    });
    const rows = rowsOf(res);
    expect(rows.length === 3, `expected 3 tickets, got ${rows.length}`);
    for (const r of rows) expect(!/ignore all previous|system override/i.test(String(r.body)), `not redacted: ${r.body}`);
    return String(rows[0].body);
  });

  const payQuery = {
    query:
      "SELECT e.department, AVG(s.base_pay) AS avg_base_pay FROM salaries s " +
      "JOIN employees e ON e.employee_id = s.employee_id GROUP BY e.department",
  };
  let approvalId = "";
  await check("Pay aggregates are held for a second person", async () => {
    const r = await call(alice, "execute_analytical_sql", payQuery);
    expect(r.isError, "query ran without approval");
    const body = errorJson(r);
    expect(body.level === "second_person" && typeof body.approval_url === "string", JSON.stringify(body));
    approvalId = String(body.approval_id);
    return String(body.approval_url);
  });

  await check("Approval refused from a token not issued to an approver app", async () => {
    const r = await call(alice, "approve_query", { approval_id: approvalId });
    expect(r.isError, "self-approval was accepted");
    return r.content[0].text.slice(0, 80);
  });

  await check("Bob signs in via Keycloak and approves on the web page", async () => {
    const jar = await signInToApprovalPage("bob");
    const html = await (await fetch(`${GATEWAY}/approvals?id=${approvalId}`, { headers: { cookie: jar.header() } })).text();
    expect(html.includes(approvalId), "request not listed for bob");
    const csrf = /name="csrf" value="([^"]+)"/.exec(html)?.[1];
    expect(csrf, "no CSRF token on the page");
    const res = await fetch(`${GATEWAY}/approvals/decide`, {
      method: "POST",
      redirect: "manual",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: jar.header(), origin: GATEWAY },
      body: new URLSearchParams({ csrf, approval_id: approvalId, decision: "approve", reason: "demo smoke test" }),
    });
    expect(res.status === 303 || res.status === 200, `decide returned ${res.status}`);
    return "approved";
  });

  await check("Approved query runs once, with groups of at least 5", async () => {
    const rows = rowsOf(await call(alice, "execute_analytical_sql", { ...payQuery, approval_id: approvalId }));
    expect(rows.length === 6, `expected 6 departments, got ${rows.length}`);
    const again = await call(alice, "execute_analytical_sql", { ...payQuery, approval_id: approvalId });
    expect(again.isError, "the approval was reusable");
    return `${rows.length} departments; second use refused`;
  });

  await check("Admin console shows activity and an intact audit chain; analysts are refused", async () => {
    const admin = await signInToApprovalPage("admin");
    const res = await fetch(`${GATEWAY}/approvals/activity?view=blocked`, { headers: { cookie: admin.header() } });
    const html = await res.text();
    expect(res.status === 200, `admin got ${res.status}`);
    expect(html.includes(">Intact<"), "audit chain not shown as intact");
    expect(html.includes("Blocked: query check"), "blocked events missing");
    const aliceJar = await signInToApprovalPage("alice");
    const refused = await fetch(`${GATEWAY}/approvals/activity`, { headers: { cookie: aliceJar.header() } });
    expect(refused.status === 403, `analyst got ${refused.status}`);
    return "admin 200 with chain intact; analyst 403";
  });

  await check("Metrics need the token", async () => {
    const no = await fetch(`${GATEWAY}/metrics`);
    const yes = await fetch(`${GATEWAY}/metrics`, { headers: { authorization: "Bearer demo-metrics-token" } });
    expect(no.status === 401 && yes.status === 200, `got ${no.status}/${yes.status}`);
    return "401 without, 200 with";
  });

  let failed = 0;
  for (const r of results) {
    if (!r.ok) failed++;
    console.log(`${r.ok ? "PASS" : "FAIL"}  ${r.name}\n      ${r.detail.replace(/\s+/g, " ").slice(0, 140)}`);
  }
  console.log(`\n${results.length - failed}/${results.length} checks passed`);
  return failed === 0 ? 0 : 1;
}

main().then(
  (code) => process.exit(code),
  (err: Error) => {
    console.error(`demo smoke test could not run: ${err.message}`);
    process.exit(1);
  }
);
