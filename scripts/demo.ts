/**
 * Stakeholder demo stack helper (docker-compose.demo.yml).
 *
 *   pnpm demo:up              build and start the stack, wait until it is ready, print how to use it
 *   pnpm demo:token <user>    print an access token for alice | carol | bob | admin
 *   pnpm demo:down            stop the stack and delete its data
 *
 * Users and passwords are demo-only values from docker/demo/keycloak/realm-demo.json.
 */
import { spawnSync } from "node:child_process";

const COMPOSE = ["compose", "-f", "docker-compose.demo.yml"];
const KEYCLOAK = "http://localhost:8080/realms/demo";
const GATEWAY = "http://localhost:8000";

const USERS: Record<string, { role: string; tenant: string; does: string }> = {
  alice: { role: "analyst", tenant: "tenant_acme", does: "asks business questions about Acme Retail" },
  carol: { role: "analyst", tenant: "tenant_globex", does: "asks business questions about Globex Supply" },
  bob: { role: "approver", tenant: "tenant_acme", does: "approves Acme's sensitive queries on the approval page" },
  admin: { role: "admin", tenant: "(all tenants)", does: "platform administrator: raw data and audit log" },
};

function docker(args: string[]): number {
  const res = spawnSync("docker", [...COMPOSE, ...args], { stdio: "inherit" });
  if (res.error) {
    console.error(`Could not run docker: ${res.error.message}. Is Docker installed and running?`);
    return 1;
  }
  return res.status ?? 1;
}

async function token(user: string): Promise<string> {
  if (!USERS[user]) {
    throw new Error(`Unknown demo user '${user}'. Use one of: ${Object.keys(USERS).join(", ")}.`);
  }
  let res: Response;
  try {
    res = await fetch(`${KEYCLOAK}/protocol/openid-connect/token`, {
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
  } catch {
    throw new Error("Keycloak is not reachable on http://localhost:8080. Start the stack with: pnpm demo:up");
  }
  const body = (await res.json()) as { access_token?: string; error?: string; error_description?: string };
  if (!res.ok || !body.access_token) {
    throw new Error(`Keycloak refused the token request: ${body.error_description ?? body.error ?? res.status}`);
  }
  return body.access_token;
}

function printInfo(): void {
  const rows = Object.entries(USERS)
    .map(([u, d]) => `  ${u.padEnd(6)} ${d.role.padEnd(9)} ${d.tenant.padEnd(14)} ${d.does}`)
    .join("\n");
  console.log(`
mcp-secure-db demo stack is ready.

  MCP endpoint     ${GATEWAY}/mcp        (OAuth bearer token required)
  Approval page    ${GATEWAY}/approvals
  Health           ${GATEWAY}/readyz
  Metrics          ${GATEWAY}/metrics    (Authorization: Bearer demo-metrics-token)
  Keycloak         http://localhost:8080   (demo realm: "demo")
  PostgreSQL       localhost:55432, database mcp_demo

Demo users (password: <user>-demo-password)
  user   role      tenant         purpose
${rows}

Get a token for an MCP client:   pnpm demo:token alice
Stop and delete everything:      pnpm demo:down
`);
}

async function main(): Promise<number> {
  const [cmd, arg] = process.argv.slice(2);
  switch (cmd) {
    case "up": {
      const code = docker(["up", "-d", "--build", "--wait", "--wait-timeout", "300"]);
      if (code !== 0) {
        console.error("\nThe demo stack did not become healthy. Recent gateway logs:");
        docker(["logs", "--tail", "40", "gateway"]);
        return code;
      }
      printInfo();
      return 0;
    }
    case "down":
      return docker(["down", "-v"]);
    case "info":
      printInfo();
      return 0;
    case "token":
      process.stdout.write(`${await token(arg ?? "alice")}\n`);
      return 0;
    default:
      console.error("Usage: tsx scripts/demo.ts <up|down|info|token [alice|carol|bob|admin]>");
      return 2;
  }
}

main().then(
  (code) => process.exit(code),
  (err: Error) => {
    console.error(err.message);
    process.exit(1);
  }
);
