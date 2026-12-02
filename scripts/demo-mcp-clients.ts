/**
 * Connects to the running demo stack as real MCP clients, using the official MCP client SDK,
 * over both ways a client can attach:
 *   - Streamable HTTP with a bearer token (Claude Code, agent frameworks, server-side bots)
 *   - stdio through scripts/mcp-http-bridge.mjs (Claude Desktop and other stdio-only clients)
 * For each demo user it runs the full session (initialize, list tools/resources/prompts,
 * read the catalog, call a certified template) and checks that each role sees exactly
 * what it should. Exits non-zero on any failure.
 *
 *   pnpm demo:clients
 */
import path from "node:path";
import { Client, StreamableHTTPClientTransport, type Transport } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";

const GATEWAY = process.env.DEMO_GATEWAY_URL ?? "http://localhost:8000";
const KEYCLOAK = process.env.DEMO_KEYCLOAK_URL ?? "http://localhost:8080/realms/demo";
const BRIDGE = path.resolve("scripts/mcp-http-bridge.mjs");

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

interface Expectation {
  user: string;
  mustHaveTools: string[];
  mustNotHaveTools: string[];
  tenantsInRevenue: number;
}

const TEMPLATES = ["monthly_revenue", "top_customers_by_revenue", "overdue_invoices_by_segment", "support_backlog"];
const EXPECT: Expectation[] = [
  {
    user: "alice",
    mustHaveTools: ["whoami", "list_tables", "describe_table", "execute_analytical_sql", ...TEMPLATES],
    mustNotHaveTools: ["get_security_audit_log", "break_glass"],
    tenantsInRevenue: 1,
  },
  {
    user: "bob",
    mustHaveTools: ["execute_analytical_sql", "approve_query", "list_pending_approvals", ...TEMPLATES],
    mustNotHaveTools: ["get_security_audit_log"],
    tenantsInRevenue: 1,
  },
  {
    user: "admin",
    mustHaveTools: ["execute_analytical_sql", "get_security_audit_log", ...TEMPLATES],
    mustNotHaveTools: [],
    tenantsInRevenue: 3,
  },
];

function textOf(result: unknown): string {
  const content = (result as { content?: Array<{ type: string; text?: string }> }).content ?? [];
  return content.map((c) => c.text ?? "").join("");
}

async function session(label: string, transport: Transport, e: Expectation): Promise<string[]> {
  const problems: string[] = [];
  const client = new Client({ name: "mcp-secure-db-demo-check", version: "1.0.0" });
  await client.connect(transport);
  try {
    const server = client.getServerVersion();
    const tools = (await client.listTools()).tools.map((t) => t.name);
    for (const t of e.mustHaveTools) if (!tools.includes(t)) problems.push(`missing tool ${t}`);
    for (const t of e.mustNotHaveTools) if (tools.includes(t)) problems.push(`should not see tool ${t}`);

    const resources = (await client.listResources()).resources.map((r) => r.uri);
    if (!resources.includes("schema://catalog")) problems.push("catalog resource not listed");
    const catalog = textOf({ content: (await client.readResource({ uri: "schema://catalog" })).contents });
    if (!catalog.includes("orders")) problems.push("catalog does not describe orders");
    if (e.user !== "admin" && catalog.includes("full_name")) problems.push("catalog shows employee names to a non-admin");

    const prompts = (await client.listPrompts()).prompts.map((p) => p.name);

    const revenue = await client.callTool({ name: "monthly_revenue", arguments: { since: "2026-06-01" } });
    if (revenue.isError) problems.push(`monthly_revenue failed: ${textOf(revenue).slice(0, 120)}`);

    const tenants = await client.callTool({
      name: "execute_analytical_sql",
      arguments: { query: "SELECT COUNT(DISTINCT tenant_id) AS tenants FROM orders" },
    });
    const n = Number((JSON.parse(textOf(tenants)) as { rows: Array<{ tenants: unknown }> }).rows[0]?.tenants);
    if (n !== e.tenantsInRevenue) problems.push(`saw ${n} tenants, expected ${e.tenantsInRevenue}`);

    console.log(
      `${problems.length ? "FAIL" : "PASS"}  ${label.padEnd(22)} ${e.user.padEnd(6)} server=${server?.name}@${server?.version} ` +
        `tools=${tools.length} resources=${resources.length} prompts=${prompts.length} tenants=${n}`
    );
    for (const p of problems) console.log(`      - ${p}`);
    return problems;
  } finally {
    await client.close();
  }
}

async function main(): Promise<number> {
  let failures = 0;
  for (const e of EXPECT) {
    const bearer = await token(e.user);
    const http = new StreamableHTTPClientTransport(new URL(`${GATEWAY}/mcp`), {
      requestInit: { headers: { authorization: `Bearer ${bearer}` } },
    });
    failures += (await session("Streamable HTTP", http, e)).length;

    const stdio = new StdioClientTransport({
      command: process.execPath,
      args: [BRIDGE, "--url", `${GATEWAY}/mcp`, "--demo-user", e.user],
      stderr: "ignore",
    });
    failures += (await session("stdio via bridge", stdio, e)).length;
  }
  console.log(failures ? `\n${failures} problem(s) found` : "\nAll client sessions behaved as expected");
  return failures ? 1 : 0;
}

main().then(
  (code) => process.exit(code),
  (err: Error) => {
    console.error(`client check could not run: ${err.stack ?? err.message}`);
    process.exit(1);
  }
);
