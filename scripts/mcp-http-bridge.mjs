#!/usr/bin/env node
/**
 * stdio <-> Streamable HTTP bridge for mcp-secure-db.
 *
 * Lets an MCP client that only launches local stdio servers (Claude Desktop, many IDE
 * agents, in-house bots) talk to a remote mcp-secure-db gateway over HTTP with a bearer
 * token. Plain Node (>= 22), no dependencies, so it can be run from anywhere:
 *
 *   node scripts/mcp-http-bridge.mjs --url http://localhost:8000/mcp --demo-user alice
 *   node scripts/mcp-http-bridge.mjs --url https://db-gateway.example.com/mcp --token-env MY_TOKEN
 *
 * Token sources (one of):
 *   --demo-user <name>   demo stack only: signs in to the local Keycloak demo realm with the
 *                        demo-only password grant and renews the token before it expires
 *   --token-env <NAME>   read a bearer token from that environment variable
 *
 * Everything the gateway enforces (roles, tenant, masking, approvals, audit) still applies:
 * the bridge only forwards JSON-RPC messages and never inspects or changes them.
 * Diagnostics go to stderr; stdout carries only MCP messages.
 */
import process from "node:process";
import readline from "node:readline";

const args = parseArgs(process.argv.slice(2));
const url = args.url ?? process.env.MCP_SECURE_DB_URL ?? "http://localhost:8000/mcp";
const keycloak = (args["keycloak-url"] ?? "http://localhost:8080/realms/demo").replace(/\/+$/, "");

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith("--")) continue;
    const key = a.slice(2);
    const next = argv[i + 1];
    if (next === undefined || next.startsWith("--")) out[key] = "true";
    else out[key] = argv[++i];
  }
  return out;
}

function log(msg) {
  process.stderr.write(`[mcp-http-bridge] ${msg}\n`);
}

// --- tokens -----------------------------------------------------------------

let cached = null; // { token, expiresAt }

async function demoToken(user) {
  const res = await fetch(`${keycloak}/protocol/openid-connect/token`, {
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
  const body = await res.json().catch(() => ({}));
  if (!res.ok || !body.access_token) {
    throw new Error(`demo sign-in for '${user}' failed: ${body.error_description ?? body.error ?? res.status}`);
  }
  return { token: body.access_token, expiresAt: Date.now() + (Number(body.expires_in) || 300) * 1000 };
}

async function bearer(forceRefresh = false) {
  if (args["token-env"]) {
    const t = process.env[args["token-env"]]?.trim();
    if (!t) throw new Error(`environment variable ${args["token-env"]} is empty`);
    return t;
  }
  if (args["demo-user"]) {
    if (forceRefresh || !cached || cached.expiresAt - Date.now() < 60_000) {
      cached = await demoToken(args["demo-user"]);
    }
    return cached.token;
  }
  throw new Error("pass --demo-user <name> or --token-env <NAME>");
}

// --- forwarding ---------------------------------------------------------------

let sessionId = null;
let ready = null; // resolves once the initialize exchange has finished

function write(message) {
  process.stdout.write(`${JSON.stringify(message)}\n`);
}

function errorReply(id, message) {
  if (id === undefined || id === null) return;
  write({ jsonrpc: "2.0", id, error: { code: -32000, message: `mcp-http-bridge: ${message}` } });
}

async function post(message, retried = false) {
  const headers = {
    "content-type": "application/json",
    accept: "application/json, text/event-stream",
    authorization: `Bearer ${await bearer(retried)}`,
  };
  if (sessionId) headers["mcp-session-id"] = sessionId;
  if (message.method !== "initialize" && process.env.MCP_PROTOCOL_VERSION) {
    headers["mcp-protocol-version"] = process.env.MCP_PROTOCOL_VERSION;
  }
  const res = await fetch(url, { method: "POST", headers, body: JSON.stringify(message) });
  if (res.status === 401 && !retried && args["demo-user"]) return post(message, true);
  const sid = res.headers.get("mcp-session-id");
  if (sid) sessionId = sid;
  if (res.status === 202 || res.status === 204) return;
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    if (res.status === 404 && sessionId && message.method !== "initialize") {
      sessionId = null; // session expired on the server; the client will re-initialize
    }
    errorReply(message.id, `HTTP ${res.status} ${text.slice(0, 300)}`);
    return;
  }
  const type = res.headers.get("content-type") ?? "";
  if (type.includes("text/event-stream")) {
    await relaySse(res);
  } else {
    const text = await res.text();
    if (text.trim()) {
      const parsed = JSON.parse(text);
      for (const m of Array.isArray(parsed) ? parsed : [parsed]) write(m);
    }
  }
}

async function relaySse(res) {
  const decoder = new TextDecoder();
  let buffer = "";
  for await (const chunk of res.body) {
    buffer += decoder.decode(chunk, { stream: true });
    let idx;
    while ((idx = buffer.search(/\r?\n\r?\n/)) !== -1) {
      const event = buffer.slice(0, idx);
      buffer = buffer.slice(idx).replace(/^\r?\n\r?\n/, "");
      const data = event
        .split(/\r?\n/)
        .filter((l) => l.startsWith("data:"))
        .map((l) => l.slice(5).replace(/^ /, ""))
        .join("\n");
      if (data.trim()) write(JSON.parse(data));
    }
  }
}

async function handle(line) {
  let message;
  try {
    message = JSON.parse(line);
  } catch {
    log("ignored a line that is not JSON");
    return;
  }
  try {
    if (message.method === "initialize") {
      let done;
      ready = new Promise((r) => (done = r));
      try {
        await post(message);
      } finally {
        done();
      }
      return;
    }
    if (ready) await ready;
    await post(message);
  } catch (err) {
    log(err.message);
    errorReply(message.id, err.message);
  }
}

async function closeSession() {
  if (!sessionId) return;
  try {
    await fetch(url, { method: "DELETE", headers: { "mcp-session-id": sessionId, authorization: `Bearer ${await bearer()}` } });
  } catch {
    // best effort
  }
}

const pending = new Set();
const rl = readline.createInterface({ input: process.stdin });
rl.on("line", (line) => {
  if (!line.trim()) return;
  const p = handle(line).finally(() => pending.delete(p));
  pending.add(p);
});
rl.on("close", async () => {
  await Promise.allSettled([...pending]);
  await closeSession();
  process.exit(0);
});

log(`forwarding stdio to ${url}${args["demo-user"] ? ` as demo user '${args["demo-user"]}'` : ""}`);
