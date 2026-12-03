/**
 * Public demo mode: makes the local demo stack reachable from ChatGPT and claude.ai, whose
 * servers (not your laptop) call MCP connectors and exchange sign-in codes.
 *
 *   pnpm demo:public      (Ctrl+C to stop; then `pnpm demo:up` returns to local mode)
 *
 * What it does:
 *  1. Opens the public URLs. With DEMO_NGROK_DOMAIN set (and an ngrok authtoken in
 *     .tools/ngrok.yml), one ngrok domain serves the gateway at / and Keycloak at /auth, and
 *     the connector URL stays the same between runs. Otherwise it opens two Cloudflare quick
 *     tunnels (no account, best-effort service, new URLs every run).
 *  2. Restarts Keycloak and the gateway on those public HTTPS URLs.
 *  3. Hardens Keycloak through its admin API, because the repo's demo passwords are public:
 *     fresh random passwords for every demo user, the admin console and every client secret.
 *  4. Adds a default client scope so tokens of every client (including dynamically registered
 *     ones) carry the gateway audience, roles and tenant.
 *  5. Pre-registers a Claude connector client, and allows dynamic client registration (used
 *     by ChatGPT) only for redirect URIs on chatgpt.com, openai.com, claude.ai and claude.com.
 *  6. Checks discovery and a full sign-in through the public URLs, then prints what to paste
 *     into each chat app. Credentials go to your terminal and the git-ignored .tools/ folder.
 *
 * Your own database: add `-- --database-url <url> --policy <file>` (the policy from
 * `mcp-secure-db --init`). The login is checked first and the stack is not touched if it is
 * unsafe; a database on this machine is reached from Docker as host.docker.internal.
 * Start with a copy or non-sensitive data: the endpoint is on the public internet.
 */
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import pg from "pg";
import { loadPolicyFromFile } from "../src/policy/loader.js";
import { checkPostgresLogin, formatLoginReport } from "../src/database/pg-login-check.js";

/** `--name value` pairs after `pnpm demo:public --`. */
function argValue(name: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? process.argv[i + 1] : undefined;
}

interface OwnDatabase {
  /** As given, reachable from this machine (used for the safety check). */
  hostUrl: string;
  /** As the gateway container reaches it. */
  containerUrl: string;
  policyFile: string;
  roleMap: Record<string, string>;
  approvals: boolean;
  label: string;
}

/** Checks your database login and policy before anything about the stack changes. */
async function prepareOwnDatabase(url: string, policyArg: string): Promise<OwnDatabase> {
  const policyFile = path.resolve(policyArg);
  if (!fs.existsSync(policyFile)) throw new Error(`policy file not found: ${policyFile}`);
  const policy = loadPolicyFromFile(policyFile);
  if (policy.engine.type !== "postgres") throw new Error("the policy must use the postgres engine");

  const client = new pg.Client({ connectionString: url });
  await client.connect().catch((e: Error) => {
    throw new Error(`could not connect to your database: ${e.message}`);
  });
  try {
    await client.query("BEGIN READ ONLY");
    const targetRoles = policy.engine.roleSwitching
      ? [...new Set(Object.values(policy.roles).filter((r) => r.tables.length || r.views.length).map((r) => r.pgRole).filter(Boolean))]
      : [];
    const report = await checkPostgresLogin(client, {
      schemas: policy.engine.allowedSchemas,
      mode: policy.engine.roleSwitching ? "roles" : "single_login",
      targetRoles,
    });
    console.log(formatLoginReport(report).replace(/^/gm, "  "));
    if (!report.ok) throw new Error("your database login is not safe for the gateway (see the FAIL lines above); nothing was changed");
  } finally {
    await client.query("ROLLBACK").catch(() => {});
    await client.end().catch(() => {});
  }

  // The gateway runs in Docker: "localhost" there is the container itself.
  const u = new URL(url);
  if (["localhost", "127.0.0.1", "::1", "[::1]"].includes(u.hostname)) u.hostname = "host.docker.internal";

  // Map the demo sign-in roles only onto roles this policy defines.
  const roleMap: Record<string, string> = {};
  if (policy.roles.analyst) roleMap["db-analysts"] = "analyst";
  if (policy.roles.admin) roleMap["db-admins"] = "admin";
  roleMap["db-approvers"] = policy.roles.approver ? "approver" : "analyst";

  return {
    hostUrl: url,
    containerUrl: u.toString(),
    policyFile,
    roleMap,
    approvals: policy.approvals.enabled,
    label: `${u.pathname.replace(/^\//, "")} (policy ${path.basename(policyFile)})`,
  };
}

const COMPOSE = ["compose", "-f", "docker-compose.demo.yml"];
let LOCAL_KC = "http://localhost:8080";
const NGROK_DOMAIN = process.env.DEMO_NGROK_DOMAIN?.trim().replace(/^https?:\/\//, "").replace(/\/+$/, "");
const NGROK_CONFIG = path.resolve(".tools/ngrok.yml");
const NGROK_ENDPOINTS = path.resolve(".tools/ngrok-endpoints.yml");
const CLOUDFLARED =
  process.env.CLOUDFLARED ?? (fs.existsSync(".tools/cloudflared.exe") ? path.resolve(".tools/cloudflared.exe") : "cloudflared");
const STATE_FILE = path.resolve(".tools/demo-public.json");
const DEMO_USERS = ["alice", "carol", "bob", "admin"];
/** Hosts whose redirect URIs dynamically registered clients may use (ChatGPT, Claude). */
const TRUSTED_CONNECTOR_HOSTS = ["chatgpt.com", "chat.openai.com", "openai.com", "claude.ai", "claude.com"];
const CLAUDE_CALLBACKS = ["https://claude.ai/api/mcp/auth_callback", "https://claude.com/api/mcp/auth_callback"];

const secret = (bytes = 18) => crypto.randomBytes(bytes).toString("base64url");
const tunnels: ChildProcess[] = [];

function startTunnelOnce(port: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const proc = spawn(CLOUDFLARED, ["tunnel", "--no-autoupdate", "--url", `http://localhost:${port}`], { stdio: ["ignore", "pipe", "pipe"] });
    const timer = setTimeout(() => {
      proc.kill();
      reject(new Error(`no tunnel URL for port ${port} within 60 s`));
    }, 60_000);
    const onData = (buf: Buffer) => {
      const text = buf.toString();
      if (/failed to request quick Tunnel/i.test(text)) {
        clearTimeout(timer);
        proc.kill();
        reject(new Error(text.trim().split(/\r?\n/).pop()!.slice(0, 200)));
        return;
      }
      // The tunnel's own address; not api.trycloudflare.com, which cloudflared also logs.
      const m = /https:\/\/(?!api\.)[a-z0-9-]+\.trycloudflare\.com/.exec(text);
      if (m) {
        clearTimeout(timer);
        tunnels.push(proc);
        resolve(m[0]);
      }
    };
    proc.stdout.on("data", onData);
    proc.stderr.on("data", onData);
    proc.on("error", (e) => reject(new Error(`could not start cloudflared (${CLOUDFLARED}): ${e.message}`)));
  });
}

/** Quick tunnels are a free, best-effort service: retry a few times before giving up. */
async function startTunnel(port: number): Promise<string> {
  let last: Error | undefined;
  for (let attempt = 1; attempt <= 4; attempt++) {
    try {
      return await startTunnelOnce(port);
    } catch (e) {
      last = e as Error;
      console.log(`  tunnel for port ${port}: attempt ${attempt} failed (${last.message}); retrying...`);
      await new Promise((r) => setTimeout(r, 10_000 * attempt));
    }
  }
  throw new Error(`Cloudflare quick tunnel unavailable for port ${port}: ${last?.message}`);
}

/**
 * One ngrok domain for both services: the gateway is the default destination and /auth/* is
 * forwarded to Keycloak through an internal endpoint (the free plan has one domain).
 * Upstreams use 127.0.0.1: Docker publishes the demo on IPv4 only.
 */
function startNgrok(domain: string): Promise<void> {
  fs.writeFileSync(
    NGROK_ENDPOINTS,
    [
      "version: 3",
      "endpoints:",
      "  - name: public",
      `    url: https://${domain}`,
      "    upstream:",
      "      url: http://127.0.0.1:8000",
      "    traffic_policy:",
      "      on_http_request:",
      "        - expressions:",
      "            - \"req.url.path.startsWith('/auth/') || req.url.path == '/auth'\"",
      "          actions:",
      "            - type: forward-internal",
      "              config:",
      "                url: https://mcpsdb-keycloak.internal",
      "  - name: keycloak",
      "    url: https://mcpsdb-keycloak.internal",
      "    upstream:",
      "      url: http://127.0.0.1:8080",
      "",
    ].join("\n")
  );
  return new Promise((resolve, reject) => {
    const proc = spawn("ngrok", ["start", "--all", "--config", NGROK_CONFIG, "--config", NGROK_ENDPOINTS, "--log", "stdout", "--log-format", "json"], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    tunnels.push(proc);
    const timer = setTimeout(() => reject(new Error("ngrok did not start the public endpoint within 60 s")), 60_000);
    const onData = (buf: Buffer) => {
      for (const line of buf.toString().split(/\r?\n/)) {
        if (/ERR_NGROK_\d+|authentication failed/i.test(line)) {
          clearTimeout(timer);
          reject(new Error(`ngrok: ${line.slice(0, 300)}`));
          return;
        }
        if (line.includes('"started tunnel"') && line.includes(domain)) {
          clearTimeout(timer);
          resolve();
        }
      }
    };
    proc.stdout.on("data", onData);
    proc.stderr.on("data", onData);
    proc.on("error", (e) => reject(new Error(`could not start ngrok: ${e.message}`)));
  });
}

async function waitFor(url: string, ok: (r: Response) => boolean, seconds: number): Promise<void> {
  const until = Date.now() + seconds * 1000;
  let last = "";
  while (Date.now() < until) {
    try {
      const r = await fetch(url, { signal: AbortSignal.timeout(5000) });
      if (ok(r)) return;
      last = `HTTP ${r.status}`;
    } catch (e) {
      last = (e as Error).message;
    }
    await new Promise((r) => setTimeout(r, 2000));
  }
  throw new Error(`${url} not ready after ${seconds} s (${last})`);
}

/** Minimal Keycloak admin API client. */
class KcAdmin {
  private token = "";
  constructor(private adminPassword: string) {}

  async login(): Promise<void> {
    const r = await fetch(`${LOCAL_KC}/realms/master/protocol/openid-connect/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "password", client_id: "admin-cli", username: "kcadmin", password: this.adminPassword }),
    });
    const body = (await r.json()) as { access_token?: string; error?: string };
    if (!body.access_token) throw new Error(`Keycloak admin sign-in failed: ${body.error ?? r.status}`);
    this.token = body.access_token;
  }

  async call<T = unknown>(method: string, p: string, body?: unknown): Promise<T> {
    const r = await fetch(`${LOCAL_KC}/admin/realms/demo${p}`, {
      method,
      headers: { authorization: `Bearer ${this.token}`, ...(body ? { "content-type": "application/json" } : {}) },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    if (!r.ok) throw new Error(`Keycloak ${method} ${p}: HTTP ${r.status} ${(await r.text()).slice(0, 300)}`);
    const text = await r.text();
    return (text ? JSON.parse(text) : undefined) as T;
  }
}

const mapper = (name: string, protocolMapper: string, config: Record<string, string>) => ({
  name,
  protocol: "openid-connect",
  protocolMapper,
  config: { "access.token.claim": "true", "id.token.claim": "false", "userinfo.token.claim": "false", ...config },
});

async function configureKeycloak(kc: KcAdmin, gatewayUrl: string, s: Record<string, string>): Promise<{ claudeSecret: string }> {
  // Fresh passwords: the realm file's demo passwords are published in the repository.
  for (const user of DEMO_USERS) {
    const [u] = await kc.call<Array<{ id: string }>>("GET", `/users?username=${user}&exact=true`);
    await kc.call("PUT", `/users/${u.id}/reset-password`, { type: "password", value: s[`pw_${user}`], temporary: false });
  }

  // Every client's tokens (including dynamically registered ones) get audience, roles, tenant.
  await kc.call("POST", "/client-scopes", {
    name: "mcp-gateway",
    description: "Audience, roles and tenant for the mcp-secure-db gateway",
    protocol: "openid-connect",
    attributes: { "include.in.token.scope": "false", "display.on.consent.screen": "false" },
    protocolMappers: [
      mapper("audience", "oidc-audience-mapper", { "included.custom.audience": "mcp-secure-db-api" }),
      mapper("realm roles", "oidc-usermodel-realm-role-mapper", { "claim.name": "roles", multivalued: "true", "jsonType.label": "String" }),
      mapper("tenant", "oidc-usermodel-attribute-mapper", {
        "user.attribute": "tenant_id",
        "claim.name": "tenant_id",
        "jsonType.label": "String",
        "aggregate.attrs": "true",
      }),
    ],
  });
  const scopes = await kc.call<Array<{ id: string; name: string }>>("GET", "/client-scopes");
  const scopeId = scopes.find((x) => x.name === "mcp-gateway")!.id;
  await kc.call("PUT", `/default-default-client-scopes/${scopeId}`);

  // Rotate every client secret from the repository's realm file.
  const clients = await kc.call<Array<{ id: string; clientId: string }>>("GET", "/clients?max=200");
  const approvals = clients.find((c) => c.clientId === "mcp-approvals")!;
  const approvalsRep = await kc.call<Record<string, unknown>>("GET", `/clients/${approvals.id}`);
  await kc.call("PUT", `/clients/${approvals.id}`, {
    ...approvalsRep,
    secret: s.approvalsSecret,
    redirectUris: [`${gatewayUrl}/approvals/callback`],
    webOrigins: [gatewayUrl],
    attributes: { ...(approvalsRep.attributes as object), "post.logout.redirect.uris": `${gatewayUrl}/*` },
  });
  const cli = clients.find((c) => c.clientId === "mcp-demo-cli")!;
  const cliRep = await kc.call<Record<string, unknown>>("GET", `/clients/${cli.id}`);
  await kc.call("PUT", `/clients/${cli.id}`, { ...cliRep, secret: s.cliSecret });

  // Pre-registered Claude connector (Claude: Advanced settings > OAuth Client ID / Secret).
  const claudeSecret = secret();
  await kc.call("POST", "/clients", {
    clientId: "claude-connector",
    name: "Claude custom connector",
    protocol: "openid-connect",
    publicClient: false,
    secret: claudeSecret,
    standardFlowEnabled: true,
    directAccessGrantsEnabled: false,
    serviceAccountsEnabled: false,
    redirectUris: CLAUDE_CALLBACKS,
    attributes: { "pkce.code.challenge.method": "S256" },
  });

  // Dynamic registration (ChatGPT): only redirect URIs on the connector hosts.
  const realm = await kc.call<{ id: string }>("GET", "");
  const comps = await kc.call<Array<{ id: string; providerId: string; subType: string; config: Record<string, string[]> }>>(
    "GET",
    `/components?parent=${realm.id}&type=org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy`
  );
  const trusted = comps.find((c) => c.providerId === "trusted-hosts" && c.subType === "anonymous");
  if (!trusted) throw new Error("Keycloak has no anonymous trusted-hosts registration policy to configure");
  await kc.call("PUT", `/components/${trusted.id}`, {
    ...trusted,
    config: {
      ...trusted.config,
      "trusted-hosts": TRUSTED_CONNECTOR_HOSTS,
      // ChatGPT registers from its own servers; check the redirect URIs instead.
      "host-sending-registration-request-must-match": ["false"],
      "client-uris-must-match": ["true"],
    },
  });
  return { claudeSecret };
}

/** fetch with a step label, retries for fresh tunnel DNS, and the underlying network error. */
async function step(label: string, url: string | URL, init?: RequestInit): Promise<Response> {
  let last: unknown;
  for (let attempt = 1; attempt <= 6; attempt++) {
    try {
      // ngrok's free plan shows browsers a warning page; this header skips it for scripts.
      const headers = new Headers(init?.headers);
      headers.set("ngrok-skip-browser-warning", "1");
      return await fetch(url, { ...init, headers, signal: AbortSignal.timeout(20_000) });
    } catch (e) {
      last = e;
      await new Promise((r) => setTimeout(r, 2500 * attempt));
    }
  }
  const e = last as Error & { cause?: { code?: string; message?: string } };
  throw new Error(`${label} (${String(url).slice(0, 120)}): ${e.message}${e.cause ? ` [${e.cause.code ?? ""} ${e.cause.message ?? ""}]` : ""}`);
}

/** Signs in with the Claude client through the public URLs, as Claude's servers would. */
async function verifyPublicSignIn(kcUrl: string, gatewayUrl: string, claudeSecret: string, password: string): Promise<string> {
  const issuer = `${kcUrl}/realms/demo`;
  let metaRes = await step("protected-resource metadata", `${gatewayUrl}/.well-known/oauth-protected-resource/mcp`);
  if (!metaRes.ok) metaRes = await step("protected-resource metadata (root)", `${gatewayUrl}/.well-known/oauth-protected-resource`);
  const meta = (await metaRes.json()) as { authorization_servers?: string[]; resource?: string };
  if (!meta.authorization_servers?.includes(issuer)) throw new Error(`protected-resource metadata does not name ${issuer}: ${JSON.stringify(meta)}`);
  const oidc = (await (await step("OpenID configuration", `${issuer}/.well-known/openid-configuration`)).json()) as {
    authorization_endpoint: string;
    token_endpoint: string;
    registration_endpoint?: string;
  };

  // Dynamic registration: allowed for chatgpt.com, refused for anything else.
  const register = (uri: string) =>
    step("dynamic registration", oidc.registration_endpoint!, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ client_name: "registration check", redirect_uris: [uri], token_endpoint_auth_method: "none" }),
    });
  const good = await register("https://chatgpt.com/connector_platform_oauth_redirect");
  const evil = await register("https://evil.example/callback");
  if (good.status !== 201) throw new Error(`dynamic registration for chatgpt.com failed: HTTP ${good.status} ${(await good.text()).slice(0, 200)}`);
  if (evil.status === 201) throw new Error("dynamic registration accepted an untrusted redirect URI");

  // Authorization code + PKCE with the Claude client, then call the gateway with the token.
  const verifier = secret(32);
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
  const auth = new URL(oidc.authorization_endpoint);
  auth.search = new URLSearchParams({
    response_type: "code",
    client_id: "claude-connector",
    redirect_uri: CLAUDE_CALLBACKS[0],
    scope: "openid",
    state: "check",
    code_challenge: challenge,
    code_challenge_method: "S256",
  }).toString();
  const jar = new Map<string, string>();
  const keep = (r: Response) => {
    for (const sc of r.headers.getSetCookie()) {
      const [pair] = sc.split(";");
      const i = pair.indexOf("=");
      jar.set(pair.slice(0, i), pair.slice(i + 1));
    }
  };
  const cookie = () => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
  const loginPage = await step("login page", auth, { redirect: "manual" });
  keep(loginPage);
  const action = /<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"/.exec(await loginPage.text())?.[1];
  if (!action) throw new Error("Keycloak login form not found on the public URL");
  const submitted = await step("login form submit", action.replace(/&amp;/g, "&"), {
    method: "POST",
    redirect: "manual",
    headers: { "content-type": "application/x-www-form-urlencoded", cookie: cookie() },
    body: new URLSearchParams({ username: "alice", password, credentialId: "" }),
  });
  const location = submitted.headers.get("location") ?? "";
  const code = new URL(location, kcUrl).searchParams.get("code");
  if (!location.startsWith(CLAUDE_CALLBACKS[0]) || !code) throw new Error(`sign-in did not redirect to Claude's callback (got ${location.slice(0, 120)})`);
  const tok = (await (
    await step("token exchange", oidc.token_endpoint, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        authorization: `Basic ${Buffer.from(`claude-connector:${claudeSecret}`).toString("base64")}`,
      },
      body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: CLAUDE_CALLBACKS[0], code_verifier: verifier }),
    })
  ).json()) as { access_token?: string; error?: string };
  if (!tok.access_token) throw new Error(`token exchange failed: ${tok.error}`);
  const mcp = await step("gateway whoami", `${gatewayUrl}/mcp`, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${tok.access_token}` },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "whoami", arguments: {} } }),
  });
  const text = await mcp.text();
  const m = /"role\\": \\"(\w+)\\"[\s\S]*?"tenantId\\": \\"(\w+)\\"/.exec(text);
  if (mcp.status !== 200 || !m) throw new Error(`gateway whoami over the public URL failed: HTTP ${mcp.status} ${text.slice(0, 200)}`);
  const listed = await step("gateway list_tables", `${gatewayUrl}/mcp`, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${tok.access_token}` },
    body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "list_tables", arguments: {} } }),
  });
  const ltext = await listed.text();
  const names = [...ltext.matchAll(/\\"name\\": \\"([A-Za-z0-9_]+)\\"/g)].map((x) => x[1]);
  const shown = [...new Set(names)].slice(0, 6);
  return `alice signed in through ${new URL(kcUrl).host} with the Claude client; gateway says role=${m[1]}, tenant=${m[2]}; tables visible to her: ${shown.length ? shown.join(", ") : "(none)"}${names.length > 6 ? ", ..." : ""}`;
}

async function main(): Promise<number> {
  const dbUrlArg = argValue("database-url");
  const policyArg = argValue("policy");
  if (Boolean(dbUrlArg) !== Boolean(policyArg)) throw new Error("--database-url and --policy go together");
  let own: OwnDatabase | undefined;
  if (dbUrlArg && policyArg) {
    console.log("Checking your database login before changing anything...");
    own = await prepareOwnDatabase(dbUrlArg, policyArg);
  }
  let gatewayUrl: string;
  let kcUrl: string;
  let kcRelativePath = "/";
  if (NGROK_DOMAIN) {
    if (!fs.existsSync(NGROK_CONFIG)) throw new Error(`no ngrok authtoken config at ${NGROK_CONFIG} (run: ngrok config add-authtoken <token> --config "${NGROK_CONFIG}")`);
    console.log(`Opening ngrok on ${NGROK_DOMAIN} (gateway at /, Keycloak at /auth)...`);
    await startNgrok(NGROK_DOMAIN);
    gatewayUrl = `https://${NGROK_DOMAIN}`;
    kcUrl = `https://${NGROK_DOMAIN}/auth`;
    kcRelativePath = "/auth";
    LOCAL_KC = "http://localhost:8080/auth";
  } else {
    console.log("Opening Cloudflare quick tunnels (set DEMO_NGROK_DOMAIN to use ngrok)...");
    gatewayUrl = await startTunnel(8000);
    kcUrl = await startTunnel(8080);
  }
  console.log(`  gateway  ${gatewayUrl}\n  keycloak ${kcUrl}`);

  const s: Record<string, string> = {
    kcAdmin: secret(),
    approvalsSecret: secret(),
    cliSecret: secret(),
    sessionKey: secret(32),
    ...Object.fromEntries(DEMO_USERS.map((u) => [`pw_${u}`, secret(9)])),
  };
  console.log("Restarting Keycloak and the gateway on the public URLs (Keycloak takes about a minute)...");
  const up = spawnSync("docker", [...COMPOSE, "up", "-d", "--build", "--force-recreate", "--wait", "--wait-timeout", "420", "keycloak", "gateway"], {
    stdio: "inherit",
    env: {
      ...process.env,
      DEMO_KC_URL: kcUrl,
      DEMO_GATEWAY_URL: gatewayUrl,
      DEMO_APPROVAL_PAGE_URL: !own || own.approvals ? `${gatewayUrl}/approvals` : "",
      ...(own
        ? { DEMO_DATABASE_URL: own.containerUrl, DEMO_POLICY_FILE: own.policyFile, DEMO_ROLE_MAP: JSON.stringify(own.roleMap) }
        : {}),
      DEMO_KC_PROXY_HEADERS: "xforwarded",
      DEMO_KC_RELATIVE_PATH: kcRelativePath,
      DEMO_KC_ADMIN_PASSWORD: s.kcAdmin,
      DEMO_APPROVALS_SECRET: s.approvalsSecret,
      DEMO_SESSION_KEY: s.sessionKey,
    },
  });
  if (up.status !== 0) throw new Error("docker compose did not bring the stack up");
  await waitFor(`${kcUrl}/realms/demo/.well-known/openid-configuration`, (r) => r.ok, 120);
  await waitFor(`${gatewayUrl}/readyz`, (r) => r.ok, 120);

  console.log("Hardening Keycloak (random passwords and secrets, connector clients)...");
  const kc = new KcAdmin(s.kcAdmin);
  await kc.login();
  const { claudeSecret } = await configureKeycloak(kc, gatewayUrl, s);

  console.log("Checking discovery, dynamic registration and a full sign-in over the public URLs...");
  const verified = await verifyPublicSignIn(kcUrl, gatewayUrl, claudeSecret, s.pw_alice);

  const state = {
    startedAt: new Date().toISOString(),
    connectorUrl: `${gatewayUrl}/mcp`,
    database: own ? own.label : "demo (mcp_demo)",
    approvalPage: !own || own.approvals ? `${gatewayUrl}/approvals` : null,
    adminConsole: !own || own.approvals ? `${gatewayUrl}/admin` : null,
    keycloak: kcUrl,
    claude: { clientId: "claude-connector", clientSecret: claudeSecret },
    users: Object.fromEntries(DEMO_USERS.map((u) => [u, s[`pw_${u}`]])),
    keycloakAdmin: { username: "kcadmin", password: s.kcAdmin },
  };
  fs.mkdirSync(path.dirname(STATE_FILE), { recursive: true });
  fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2));

  console.log(`
Public demo is live. ${verified}.

  Database            ${state.database}
  MCP connector URL   ${state.connectorUrl}
  Approval page       ${state.approvalPage ?? "off (the policy has no approval rules; add an approvals: section to use it)"}
  Admin console       ${state.adminConsole ?? "off (it shares the approval page's sign-in)"}

claude.ai  (Settings > Connectors > Add custom connector)
  URL:            ${state.connectorUrl}
  Advanced settings > OAuth Client ID:      claude-connector
                      OAuth Client Secret:  ${claudeSecret}

ChatGPT  (Settings > Connectors > Create, with Developer mode on)
  MCP server URL: ${state.connectorUrl}
  Authentication: OAuth (ChatGPT registers itself; leave client fields empty)

Sign in as (fresh passwords for this session; the repo's demo passwords no longer work):
${DEMO_USERS.map((u) => `  ${u.padEnd(6)} ${s[`pw_${u}`]}`).join("\n")}

Saved to ${STATE_FILE} (git-ignored). These URLs change every time you run this.
Press Ctrl+C to close the tunnels. Then run \`pnpm demo:up\` to return to local mode.
`);

  await new Promise<void>((resolve) => {
    process.on("SIGINT", resolve);
    process.on("SIGTERM", resolve);
  });
  return 0;
}

function closeTunnels() {
  for (const t of tunnels) t.kill();
}

main().then(
  (code) => {
    closeTunnels();
    process.exit(code);
  },
  (err: Error) => {
    console.error(`demo:public failed: ${err.message}`);
    closeTunnels();
    process.exit(1);
  }
);
