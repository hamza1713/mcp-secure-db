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
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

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
  Admin console    ${GATEWAY}/admin        (sign in as admin)
  Health           ${GATEWAY}/readyz
  Metrics          ${GATEWAY}/metrics    (Authorization: Bearer demo-metrics-token)
  Keycloak         http://localhost:8080   (demo realm: "demo")
  PostgreSQL       localhost:55432, database mcp_demo

Demo users (password: <user>-demo-password)
  user   role      tenant         purpose
${rows}

Connect an MCP client:           pnpm demo:connect alice
Get a token for an MCP client:   pnpm demo:token alice
Stop and delete everything:      pnpm demo:down
`);
}

/** Where Claude Desktop keeps claude_desktop_config.json on this machine (first existing wins). */
function claudeDesktopConfigPath(): string {
  const home = os.homedir();
  const candidates: string[] = [];
  if (process.platform === "win32") {
    const local = process.env.LOCALAPPDATA ?? path.join(home, "AppData", "Local");
    const dataRoot = path.join(local, "Claude-Data");
    if (fs.existsSync(dataRoot)) {
      for (const d of fs.readdirSync(dataRoot)) candidates.push(path.join(dataRoot, d, "claude_desktop_config.json"));
    }
    candidates.push(path.join(process.env.APPDATA ?? path.join(home, "AppData", "Roaming"), "Claude", "claude_desktop_config.json"));
  } else if (process.platform === "darwin") {
    candidates.push(path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"));
  } else {
    candidates.push(path.join(home, ".config", "Claude", "claude_desktop_config.json"));
  }
  return candidates.find((c) => fs.existsSync(c)) ?? candidates[candidates.length - 1];
}

function bridgeServer(user: string) {
  return {
    command: "node",
    args: [path.resolve("scripts/mcp-http-bridge.mjs"), "--url", `${GATEWAY}/mcp`, "--demo-user", user],
  };
}

function printConnect(user: string): void {
  const name = `secure-db-${user}`;
  const stdio = { mcpServers: { [name]: bridgeServer(user) } };
  const http = {
    mcpServers: {
      [name]: { type: "http", url: `${GATEWAY}/mcp`, headers: { Authorization: "Bearer ${MCP_SECURE_DB_TOKEN}" } },
    },
  };
  console.log(`
Connect an MCP client to the demo stack as '${user}' (${USERS[user].role}, ${USERS[user].tenant}).

1) Claude Desktop (stdio bridge; renews the token itself)
   Config file: ${claudeDesktopConfigPath()}
   Merge this in, or run: pnpm demo:connect ${user} --write-claude-desktop
${JSON.stringify(stdio, null, 2)}
   Then quit Claude Desktop completely and start it again.

2) Claude Code
   claude mcp add ${name} -- node "${path.resolve("scripts/mcp-http-bridge.mjs")}" --url ${GATEWAY}/mcp --demo-user ${user}
   or over HTTP with a token (valid 8 hours in the demo realm):
   claude mcp add --transport http ${name} ${GATEWAY}/mcp --header "Authorization: Bearer <pnpm demo:token ${user}>"

3) Cursor, VS Code, Windsurf and other clients with an mcpServers config
   stdio: the same JSON as for Claude Desktop.
   HTTP (set MCP_SECURE_DB_TOKEN from: pnpm demo:token ${user}):
${JSON.stringify(http, null, 2)}

4) Your own bot or RAG app: see scripts/secure-db-agent.ts and docs/CONNECTING_CLIENTS.md
`);
}

function writeClaudeDesktop(user: string): number {
  const file = claudeDesktopConfigPath();
  let config: Record<string, unknown> = {};
  if (fs.existsSync(file)) {
    const raw = fs.readFileSync(file, "utf8");
    config = raw.trim() ? (JSON.parse(raw) as Record<string, unknown>) : {};
    const backup = `${file}.bak-${new Date().toISOString().replace(/[:.]/g, "-")}`;
    fs.copyFileSync(file, backup);
    console.log(`Backed up ${file}\n      to ${backup}`);
  } else {
    fs.mkdirSync(path.dirname(file), { recursive: true });
  }
  const servers = (config.mcpServers ?? {}) as Record<string, unknown>;
  servers[`secure-db-${user}`] = bridgeServer(user);
  config.mcpServers = servers;
  fs.writeFileSync(file, `${JSON.stringify(config, null, 2)}\n`);
  console.log(`Added MCP server 'secure-db-${user}' to ${file}.\nQuit Claude Desktop completely and start it again to load it.`);
  return 0;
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
    case "connect": {
      const user = arg && !arg.startsWith("--") ? arg : "alice";
      if (!USERS[user]) throw new Error(`Unknown demo user '${user}'. Use one of: ${Object.keys(USERS).join(", ")}.`);
      if (process.argv.includes("--write-claude-desktop")) return writeClaudeDesktop(user);
      printConnect(user);
      return 0;
    }
    default:
      console.error(
        "Usage: tsx scripts/demo.ts <up|down|info|token [user]|connect [user] [--write-claude-desktop]>"
      );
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
