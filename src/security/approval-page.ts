/**
 * Web approval page (Phase 2 follow-up; first piece of the Phase 4 approvals inbox).
 *
 * A person signs in at the identity provider with the OAuth 2.0 authorization
 * code flow (PKCE, S256) from a dedicated approver client, then approves or
 * denies pending requests. The page holds no decision logic of its own: the
 * signed-in person's access token is verified exactly like a token on /mcp
 * (signature, issuer, audience, expiry) and every decision goes through the same
 * approval checks as the approve_query and deny_query tools (approver client,
 * recent sign-in, no agent or delegation, can_approve, tenant, no self-approval
 * for second_person), and is audited the same way.
 *
 * Sessions are stateless so replicas can share them: the access token is kept in
 * an AES-256-GCM encrypted, HttpOnly cookie that expires with the token. Forms
 * carry a CSRF token bound to the session and are refused unless the request
 * comes from the page's own origin.
 */
import crypto from "node:crypto";

export const APPROVAL_PAGE_PATH = "/approvals";
/** Read-only activity view of the same console (same sign-in and session cookie path). */
export const ACTIVITY_PATH = `${APPROVAL_PAGE_PATH}/activity`;
const MIN_SESSION_KEY_BYTES = 32;
/** How long a sign-in attempt (state, PKCE verifier) stays valid. */
const LOGIN_TTL_SECONDS = 600;
/** Upper bound for the session cookie, whatever the token says. */
const MAX_SESSION_SECONDS = 8 * 3600;

export class ApprovalPageConfigError extends Error {
  constructor(message: string) {
    super(`ConfigurationError: ${message}`);
    this.name = "ApprovalPageConfigError";
  }
}

export interface ApprovalPageConfig {
  /** Public URL of the page, ending in /approvals (redirect URI = <pageUrl>/callback). */
  pageUrl: URL;
  /** OAuth client id of the approver app registered for this page. */
  clientId: string;
  /** Client secret, when the approver client is confidential. */
  clientSecret?: string;
  /** At least 32 bytes; encrypts cookies and signs CSRF tokens (same value on every replica). */
  sessionKey: Buffer;
  /** Space-separated scopes to request (default "openid"). */
  scopes: string;
}

function parseKey(raw: string): Buffer {
  return /^[0-9a-f]+$/i.test(raw) && raw.length % 2 === 0
    ? Buffer.from(raw, "hex")
    : Buffer.from(raw, "utf8");
}

function isLocalHost(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";
}

/**
 * Reads the page settings. Returns null when MCP_SECURE_DB_APPROVAL_PAGE_URL is
 * unset (page off); throws when it is set but the rest is incomplete or unsafe.
 */
export function readApprovalPageConfigFromEnv(
  env: NodeJS.ProcessEnv = process.env
): ApprovalPageConfig | null {
  const urlRaw = env.MCP_SECURE_DB_APPROVAL_PAGE_URL?.trim();
  if (!urlRaw) return null;
  let pageUrl: URL;
  try {
    pageUrl = new URL(urlRaw);
  } catch {
    throw new ApprovalPageConfigError(`MCP_SECURE_DB_APPROVAL_PAGE_URL must be an absolute URL (got '${urlRaw}').`);
  }
  if (pageUrl.protocol !== "https:" && !(pageUrl.protocol === "http:" && isLocalHost(pageUrl.hostname))) {
    throw new ApprovalPageConfigError("MCP_SECURE_DB_APPROVAL_PAGE_URL must use https (http is allowed only for localhost).");
  }
  if (pageUrl.search || pageUrl.hash || pageUrl.username || pageUrl.password) {
    throw new ApprovalPageConfigError("MCP_SECURE_DB_APPROVAL_PAGE_URL must not carry a query, fragment or credentials.");
  }
  const path = pageUrl.pathname.replace(/\/+$/, "");
  if (path !== APPROVAL_PAGE_PATH) {
    throw new ApprovalPageConfigError(`MCP_SECURE_DB_APPROVAL_PAGE_URL must end in ${APPROVAL_PAGE_PATH} (got '${pageUrl.pathname}').`);
  }
  pageUrl = new URL(APPROVAL_PAGE_PATH, pageUrl.origin);

  const clientId = env.MCP_SECURE_DB_APPROVAL_CLIENT_ID?.trim();
  if (!clientId) {
    throw new ApprovalPageConfigError("MCP_SECURE_DB_APPROVAL_CLIENT_ID is required when the approval page is enabled.");
  }
  const keyRaw = env.MCP_SECURE_DB_APPROVAL_SESSION_KEY?.trim();
  if (!keyRaw) {
    throw new ApprovalPageConfigError("MCP_SECURE_DB_APPROVAL_SESSION_KEY is required when the approval page is enabled.");
  }
  const sessionKey = parseKey(keyRaw);
  if (sessionKey.length < MIN_SESSION_KEY_BYTES) {
    throw new ApprovalPageConfigError(`MCP_SECURE_DB_APPROVAL_SESSION_KEY must be at least ${MIN_SESSION_KEY_BYTES} bytes.`);
  }
  const clientSecret = env.MCP_SECURE_DB_APPROVAL_CLIENT_SECRET?.trim() || undefined;
  const scopes = env.MCP_SECURE_DB_APPROVAL_SCOPES?.trim() || "openid";
  return { pageUrl, clientId, ...(clientSecret ? { clientSecret } : {}), sessionKey, scopes };
}

// ---------------------------------------------------------------------------
// Cookie sealing and CSRF
// ---------------------------------------------------------------------------

/** Keys derived from the session key, one per purpose. */
export class PageKeys {
  private readonly sealKey: Buffer;
  private readonly csrfKey: Buffer;

  constructor(sessionKey: Buffer) {
    this.sealKey = Buffer.from(crypto.hkdfSync("sha256", sessionKey, "mcp-secure-db/approval-page/v1", "seal", 32));
    this.csrfKey = Buffer.from(crypto.hkdfSync("sha256", sessionKey, "mcp-secure-db/approval-page/v1", "csrf", 32));
  }

  /** AES-256-GCM; the cookie name is authenticated so one cookie cannot stand in for another. */
  seal(purpose: string, value: unknown): string {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", this.sealKey, iv);
    cipher.setAAD(Buffer.from(purpose, "utf8"));
    const ct = Buffer.concat([cipher.update(JSON.stringify(value), "utf8"), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), ct]).toString("base64url");
  }

  open<T>(purpose: string, sealed: string | undefined): T | null {
    if (!sealed || sealed.length > 8192) return null;
    try {
      const raw = Buffer.from(sealed, "base64url");
      if (raw.length < 29) return null;
      const decipher = crypto.createDecipheriv("aes-256-gcm", this.sealKey, raw.subarray(0, 12));
      decipher.setAAD(Buffer.from(purpose, "utf8"));
      decipher.setAuthTag(raw.subarray(12, 28));
      const pt = Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]);
      return JSON.parse(pt.toString("utf8")) as T;
    } catch {
      return null;
    }
  }

  /** CSRF token bound to one session (its access token). */
  csrfFor(accessToken: string): string {
    return crypto
      .createHmac("sha256", this.csrfKey)
      .update(crypto.createHash("sha256").update(accessToken, "utf8").digest())
      .digest("base64url");
  }

  csrfValid(accessToken: string, presented: unknown): boolean {
    if (typeof presented !== "string" || presented.length === 0 || presented.length > 128) return false;
    const expected = Buffer.from(this.csrfFor(accessToken), "utf8");
    const got = Buffer.from(presented, "utf8");
    return got.length === expected.length && crypto.timingSafeEqual(got, expected);
  }
}

export function timingSafeEqualStr(a: string, b: string): boolean {
  const ab = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  return ab.length === bb.length && crypto.timingSafeEqual(ab, bb);
}

/** PKCE (RFC 7636, S256). */
export function pkcePair(): { verifier: string; challenge: string } {
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier, "ascii").digest("base64url");
  return { verifier, challenge };
}

export function parseCookies(header: string | null | undefined): Record<string, string> {
  const out: Record<string, string> = Object.create(null);
  for (const part of (header ?? "").split(";")) {
    const i = part.indexOf("=");
    if (i <= 0) continue;
    const name = part.slice(0, i).trim();
    if (!(name in out)) out[name] = part.slice(i + 1).trim();
  }
  return out;
}

// ---------------------------------------------------------------------------
// HTML
// ---------------------------------------------------------------------------

export function escapeHtml(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const PAGE_CSS = `
:root{color-scheme:light dark;--fg:#1d1d1f;--muted:#5f6368;--bg:#fafafa;--card:#fff;--line:#dadce0;--accent:#1a5fb4;--ok:#1e7d32;--on-ok:#fff;--bad:#b3261e;--warn:#9a5b00}
@media (prefers-color-scheme:dark){:root{--fg:#e8eaed;--muted:#a8adb4;--bg:#16181b;--card:#1f2226;--line:#3c4043;--accent:#8ab4f8;--ok:#81c995;--on-ok:#0d2615;--bad:#f28b82;--warn:#fdd663}}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;color:var(--fg);background:var(--bg)}
header{display:flex;justify-content:space-between;align-items:center;gap:1rem;padding:.9rem 1.5rem;border-bottom:1px solid var(--line);background:var(--card)}
header h1{font-size:1.05rem;margin:0}main{max-width:62rem;margin:0 auto;padding:1.5rem}
.who{color:var(--muted);font-size:.9rem}.account{display:flex;align-items:center;gap:.75rem}.account form{margin:0}.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:1rem 1.25rem;margin:0 0 1rem}
.card.focus{border-color:var(--accent);box-shadow:0 0 0 1px var(--accent)}
dl{display:grid;grid-template-columns:9rem 1fr;gap:.25rem 1rem;margin:.5rem 0 1rem}dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:.75rem;margin:0 0 .75rem;font:13px/1.45 ui-monospace,Consolas,monospace}
.level{display:inline-block;padding:.05rem .5rem;border:1px solid var(--line);border-radius:99px;font-size:.8rem}
form.decide{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center}form.decide input[type=text]{flex:1 1 16rem;padding:.45rem .6rem;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg)}
button,.button{font:inherit;padding:.45rem 1rem;border-radius:6px;border:1px solid var(--line);background:var(--card);color:var(--fg);cursor:pointer;text-decoration:none;display:inline-block}
button.approve{background:var(--ok);border-color:var(--ok);color:var(--on-ok)}button.deny{color:var(--bad);border-color:var(--bad)}
.notice{padding:.75rem 1rem;border-radius:6px;border:1px solid var(--line);margin:0 0 1rem}.notice.err{border-color:var(--bad)}.notice.ok{border-color:var(--ok)}
.muted{color:var(--muted)}
nav.console{display:flex;gap:1rem;align-items:center}nav.console a{color:var(--fg);text-decoration:none;padding:.2rem 0;border-bottom:2px solid transparent}nav.console a.current{border-bottom-color:var(--accent);font-weight:600}
main.wide{max-width:84rem}h2{font-size:1rem;margin:0 0 .5rem}
.stats{display:flex;flex-wrap:wrap;gap:.75rem;margin:0 0 .5rem}.stat{flex:1 1 8rem;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:.75rem 1rem}.stat .n{font-size:1.6rem;font-weight:600}
.stat.ok .n{color:var(--ok)}.stat.bad .n{color:var(--bad)}.stat.warn .n{color:var(--warn)}
.cols{display:grid;grid-template-columns:repeat(auto-fit,minmax(16rem,1fr));gap:1rem;margin:0 0 1rem}.cols .card{margin:0}
ul.plain{list-style:none;margin:0;padding:0}ul.plain li{padding:.15rem 0}
.pill{display:inline-block;padding:.05rem .55rem;border-radius:99px;border:1px solid var(--line);font-size:.8rem;white-space:nowrap}.pill.ok{border-color:var(--ok);color:var(--ok)}.pill.bad{border-color:var(--bad);color:var(--bad)}.pill.warn{border-color:var(--warn);color:var(--warn)}
nav.tabs{display:flex;gap:.25rem;margin:.25rem 0 .75rem}a.tab{padding:.3rem .8rem;border:1px solid var(--line);border-radius:99px;color:var(--fg);text-decoration:none;font-size:.9rem}a.tab.current{border-color:var(--accent);color:var(--accent);font-weight:600}
form.filters{display:flex;flex-wrap:wrap;gap:.5rem;margin:0 0 .75rem}form.filters input[type=text]{flex:1 1 10rem;padding:.4rem .6rem;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg)}
table{width:100%;border-collapse:collapse;font-size:.88rem}th,td{text-align:left;vertical-align:top;padding:.45rem .5rem;border-top:1px solid var(--line)}th{color:var(--muted);font-weight:500}
.scroll{overflow-x:auto}td code{font:12px/1.4 ui-monospace,Consolas,monospace;overflow-wrap:anywhere;word-break:break-word}td:nth-child(6){min-width:16rem}.why{font-size:.8rem;margin-top:.2rem}.nowrap{white-space:nowrap}
`;

export const PAGE_CSS_HASH = `sha256-${crypto.createHash("sha256").update(PAGE_CSS, "utf8").digest("base64")}`;

export function securityHeaders(): Record<string, string> {
  return {
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store",
    "content-security-policy": `default-src 'none'; style-src '${PAGE_CSS_HASH}'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
    // Not "no-referrer": with it, browsers send `Origin: null` on the page's own form
    // posts, and the same-origin check below refuses every Approve/Deny click.
    // "same-origin" still sends nothing to other sites.
    "referrer-policy": "same-origin",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "cross-origin-opener-policy": "same-origin",
  };
}

export interface ConsoleNav {
  current: "approvals" | "activity";
  showActivity: boolean;
}

export function renderShell(
  title: string,
  body: string,
  who?: { principal: string; role: string; csrf: string },
  nav?: ConsoleNav
): string {
  const links = nav
    ? `<nav class="console"><a href="${APPROVAL_PAGE_PATH}"${nav.current === "approvals" ? ' class="current"' : ""}>Approvals</a>${
        nav.showActivity
          ? `<a href="${ACTIVITY_PATH}"${nav.current === "activity" ? ' class="current"' : ""}>Activity</a>`
          : ""
      }</nav>`
    : "";
  const right = who
    ? `<span class="who">${escapeHtml(who.principal)} · ${escapeHtml(who.role)}</span>
       <form method="post" action="${APPROVAL_PAGE_PATH}/logout"><input type="hidden" name="csrf" value="${escapeHtml(who.csrf)}"><button type="submit">Sign out</button></form>`
    : "";
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(title)} · mcp-secure-db</title><style>${PAGE_CSS}</style></head>
<body><header><h1>mcp-secure-db console</h1>${links}<div class="account">${right}</div></header><main${
    nav?.current === "activity" ? ' class="wide"' : ""
  }>${body}</main></body></html>`;
}

export interface PendingView {
  approval_id: string;
  status: string;
  level: string;
  rules: string[];
  tool: string;
  query: string;
  requester: { principal: string; baseRole: string; agentId?: string; tenantId?: string };
  created_at: string;
  expires_at: string;
}

const LEVEL_TEXT: Record<string, string> = {
  confirm: "Confirm",
  user_step_up: "User step-up",
  second_person: "Second person",
};

export function renderPendingList(args: {
  pending: PendingView[];
  canApproveOthers: boolean;
  principal: string;
  csrf: string;
  focusId?: string;
  notice?: { kind: "ok" | "err"; text: string };
}): string {
  const parts: string[] = [];
  if (args.notice) {
    parts.push(`<p class="notice ${args.notice.kind}" role="status">${escapeHtml(args.notice.text)}</p>`);
  }
  parts.push(
    `<p class="muted">${
      args.canApproveOthers
        ? "Pending requests you can see. Check the query before you decide; each approval runs exactly this request once."
        : "Your own pending requests. Your role cannot approve other people's queries."
    }</p>`
  );
  if (args.focusId && !args.pending.some((p) => p.approval_id === args.focusId)) {
    parts.push(
      `<p class="notice err">Request ${escapeHtml(args.focusId)} is not pending or not visible to you (decided, expired, or another tenant's).</p>`
    );
  }
  if (args.pending.length === 0) {
    parts.push(`<div class="card"><p>No pending requests.</p></div>`);
  }
  for (const p of args.pending) {
    const own = p.requester.principal === args.principal;
    const selfBlocked = own && p.level === "second_person";
    const id = escapeHtml(p.approval_id);
    parts.push(`<section class="card${p.approval_id === args.focusId ? " focus" : ""}" id="${id}">
<div><span class="level">${escapeHtml(LEVEL_TEXT[p.level] ?? p.level)}</span> <code>${id}</code></div>
<dl>
<dt>Requested by</dt><dd>${escapeHtml(p.requester.principal)} (${escapeHtml(p.requester.baseRole)})</dd>
<dt>Agent</dt><dd>${p.requester.agentId ? escapeHtml(p.requester.agentId) : "none (direct)"}</dd>
<dt>Tenant</dt><dd>${p.requester.tenantId ? escapeHtml(p.requester.tenantId) : "none"}</dd>
<dt>Tool</dt><dd>${escapeHtml(p.tool)}</dd>
<dt>Rules</dt><dd>${escapeHtml(p.rules.join(", "))}</dd>
<dt>Requested</dt><dd>${escapeHtml(p.created_at)}</dd>
<dt>Expires</dt><dd>${escapeHtml(p.expires_at)}</dd>
</dl>
<pre>${escapeHtml(p.query)}</pre>
<form class="decide" method="post" action="${APPROVAL_PAGE_PATH}/decide">
<input type="hidden" name="csrf" value="${escapeHtml(args.csrf)}">
<input type="hidden" name="approval_id" value="${id}">
<input type="text" name="reason" maxlength="500" placeholder="Reason (optional)" aria-label="Reason">
${selfBlocked ? "" : `<button class="approve" type="submit" name="decision" value="approve">Approve</button>`}
<button class="deny" type="submit" name="decision" value="deny">${own ? "Withdraw" : "Deny"}</button>
${selfBlocked ? `<span class="muted">A second person must approve your own request.</span>` : ""}
</form>
</section>`);
  }
  return parts.join("\n");
}

export function renderSignIn(message?: string, focusId?: string, next?: "activity"): string {
  const href = `${APPROVAL_PAGE_PATH}/login${
    focusId ? `?id=${encodeURIComponent(focusId)}` : next ? `?next=${next}` : ""
  }`;
  const purpose =
    next === "activity"
      ? "see what agents and people asked, and what the gateway allowed, held or blocked"
      : "review queries waiting for approval";
  return `${message ? `<p class="notice err" role="alert">${escapeHtml(message)}</p>` : ""}
<div class="card"><p>Sign in with your organisation account to ${purpose}.</p>
<p><a class="button" href="${escapeHtml(href)}">Sign in</a></p>
<p class="muted">Approvals need a recent sign-in from this page's approver app; agents and delegated tokens cannot approve.</p></div>`;
}

/** Approval ids are apr_ + 32 hex characters. */
export function isApprovalId(value: unknown): value is string {
  return typeof value === "string" && /^apr_[0-9a-f]{32}$/.test(value);
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

/** Verified identity in the shape the MCP handlers read from ctx.auth. */
export interface PageAuth {
  clientId?: string;
  permissions: string[];
  user: unknown;
  payload: Record<string, unknown>;
}

export interface ToolLikeResult {
  isError?: boolean;
  content: Array<{ text: string }>;
}

export interface ApprovalPageDeps {
  config: ApprovalPageConfig;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  /** Extra authorization parameters (for example Auth0's `audience`); cannot override the flow's own. */
  extraAuthParams?: Record<string, string>;
  /** Maximum sign-in age the approval checks accept; sent as max_age. */
  maxAuthAgeSeconds: number;
  /** Verifies an access token like the /mcp gate does; null when invalid. */
  verifyAccessToken: (token: string) => Promise<PageAuth | null>;
  /** Caller identity for the header (principal and base role). */
  whoami: (ctx: { auth: PageAuth }) => { principal: string; role: string; authenticated: boolean };
  listPending: (ctx: { auth: PageAuth }) => Promise<ToolLikeResult>;
  decide: (
    decision: "approved" | "denied",
    args: { approval_id: string; reason?: string },
    ctx: { auth: PageAuth }
  ) => Promise<ToolLikeResult>;
  log: (event: string, detail: Record<string, unknown>) => void;
  now: () => number;
  fetchImpl?: typeof fetch;
  /**
   * Read-only activity view. Returns the page body, or a refusal for callers who may not
   * read the audit log. When absent, the console has no Activity tab.
   */
  activity?: (
    ctx: { auth: PageAuth },
    params: URLSearchParams
  ) => Promise<{ ok: true; body: string } | { ok: false; message: string }>;
  /** Whether to show the Activity tab to this caller. */
  canViewActivity?: (ctx: { auth: PageAuth }) => boolean;
}

interface LoginState {
  state: string;
  verifier: string;
  focusId?: string;
  /** Page to return to after sign-in. */
  next?: "activity";
  exp: number;
}

interface SessionState {
  at: string;
  exp: number;
}

/** Minimal slice of the Hono app the page needs. */
export interface RouteHost {
  get(path: string, handler: (c: any) => Response | Promise<Response>): unknown;
  post(path: string, handler: (c: any) => Response | Promise<Response>): unknown;
}

const RESERVED_AUTH_PARAMS = new Set([
  "response_type",
  "client_id",
  "redirect_uri",
  "scope",
  "state",
  "code_challenge",
  "code_challenge_method",
  "max_age",
]);

export function readExtraAuthParams(env: NodeJS.ProcessEnv = process.env): Record<string, string> {
  const raw = env.MCP_SECURE_DB_APPROVAL_AUTH_PARAMS?.trim();
  if (!raw) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new ApprovalPageConfigError("MCP_SECURE_DB_APPROVAL_AUTH_PARAMS must be a JSON object of strings.");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new ApprovalPageConfigError("MCP_SECURE_DB_APPROVAL_AUTH_PARAMS must be a JSON object of strings.");
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
    if (typeof v !== "string") {
      throw new ApprovalPageConfigError(`MCP_SECURE_DB_APPROVAL_AUTH_PARAMS value for '${k}' must be a string.`);
    }
    if (RESERVED_AUTH_PARAMS.has(k)) {
      throw new ApprovalPageConfigError(`MCP_SECURE_DB_APPROVAL_AUTH_PARAMS cannot set '${k}'.`);
    }
    out[k] = v;
  }
  return out;
}

const MAX_FORM_BYTES = 8192;

export function registerApprovalPage(app: RouteHost, deps: ApprovalPageDeps): void {
  const { config } = deps;
  const keys = new PageKeys(config.sessionKey);
  const secure = config.pageUrl.protocol === "https:";
  const prefix = secure ? "__Secure-" : "";
  const LOGIN_COOKIE = `${prefix}mcpsdb_approval_login`;
  const SESSION_COOKIE = `${prefix}mcpsdb_approval_session`;
  const redirectUri = `${config.pageUrl.origin}${APPROVAL_PAGE_PATH}/callback`;
  const doFetch = deps.fetchImpl ?? fetch;
  const nowSec = () => Math.floor(deps.now() / 1000);

  const cookie = (name: string, value: string, maxAge: number) =>
    `${name}=${value}; Path=${APPROVAL_PAGE_PATH}; HttpOnly; SameSite=Lax; Max-Age=${Math.max(0, Math.floor(maxAge))}${
      secure ? "; Secure" : ""
    }`;
  const clearCookie = (name: string) => cookie(name, "", 0);

  const html = (status: number, body: string, setCookies: string[] = []) => {
    const headers = new Headers(securityHeaders());
    for (const sc of setCookies) headers.append("set-cookie", sc);
    return new Response(body, { status, headers });
  };
  const redirect = (location: string, setCookies: string[] = [], status = 303) => {
    const headers = new Headers({ location, "cache-control": "no-store", "referrer-policy": "no-referrer" });
    for (const sc of setCookies) headers.append("set-cookie", sc);
    return new Response(null, { status, headers });
  };
  const signInPage = (
    status: number,
    message?: string,
    focusId?: string,
    setCookies: string[] = [],
    next?: "activity"
  ) => html(status, renderShell("Sign in", renderSignIn(message, focusId, next)), setCookies);
  const navFor = (auth: PageAuth, current: ConsoleNav["current"]): ConsoleNav => ({
    current,
    showActivity: Boolean(deps.activity && deps.canViewActivity?.({ auth })),
  });
  const refused = (text: string) => html(403, renderShell("Refused", `<p class="notice err">${escapeHtml(text)}</p>`));

  const rawRequest = (c: any): Request => c.req.raw as Request;
  const cookiesOf = (c: any) => parseCookies(rawRequest(c).headers.get("cookie"));
  const focusParam = (c: any) => {
    const id = new URL(rawRequest(c).url).searchParams.get("id");
    return isApprovalId(id) ? id : undefined;
  };

  /** The request's verified session, or null (expired, tampered or no longer valid token). */
  async function session(c: any): Promise<{ token: string; auth: PageAuth } | null> {
    const s = keys.open<SessionState>("session", cookiesOf(c)[SESSION_COOKIE]);
    if (!s || typeof s.at !== "string" || !(s.exp > nowSec())) return null;
    const auth = await deps.verifyAccessToken(s.at).catch(() => null);
    return auth ? { token: s.at, auth } : null;
  }

  /** Forms must come from the page's own origin (CSRF defence in depth). */
  function sameOrigin(c: any): boolean {
    const h = rawRequest(c).headers;
    const origin = h.get("origin");
    if (origin) return origin === config.pageUrl.origin;
    const referer = h.get("referer");
    if (!referer) return false;
    try {
      return new URL(referer).origin === config.pageUrl.origin;
    } catch {
      return false;
    }
  }

  async function readForm(c: any): Promise<URLSearchParams | null> {
    const req = rawRequest(c);
    const type = req.headers.get("content-type") ?? "";
    if (!type.toLowerCase().startsWith("application/x-www-form-urlencoded")) return null;
    const text = await req.text();
    if (Buffer.byteLength(text, "utf8") > MAX_FORM_BYTES) return null;
    return new URLSearchParams(text);
  }

  async function listPage(
    sess: { token: string; auth: PageAuth },
    focusId: string | undefined,
    notice?: { kind: "ok" | "err"; text: string }
  ): Promise<Response> {
    const ctx = { auth: sess.auth };
    const who = deps.whoami(ctx);
    const csrf = keys.csrfFor(sess.token);
    const header = { principal: who.principal, role: who.role, csrf };
    const nav = navFor(sess.auth, "approvals");
    if (!who.authenticated) {
      return html(
        403,
        renderShell("Not allowed", `<p class="notice err">Your account has no role on this gateway.</p>`, header)
      );
    }
    const res = await deps.listPending(ctx);
    if (res.isError) {
      return html(
        403,
        renderShell("Not allowed", `<p class="notice err">${escapeHtml(res.content[0]?.text ?? "Not allowed.")}</p>`, header, nav)
      );
    }
    const body = JSON.parse(res.content[0].text) as { pending: PendingView[]; can_approve_others: boolean };
    return html(
      200,
      renderShell(
        "Pending approvals",
        renderPendingList({
          pending: body.pending,
          canApproveOthers: body.can_approve_others,
          principal: who.principal,
          csrf,
          ...(focusId ? { focusId } : {}),
          ...(notice ? { notice } : {}),
        }),
        header,
        nav
      )
    );
  }

  app.get(APPROVAL_PAGE_PATH, async (c) => {
    const focusId = focusParam(c);
    const sess = await session(c);
    if (!sess) {
      const hadCookie = Boolean(cookiesOf(c)[SESSION_COOKIE]);
      return signInPage(
        200,
        hadCookie ? "Your session has ended. Sign in again." : undefined,
        focusId,
        hadCookie ? [clearCookie(SESSION_COOKIE)] : []
      );
    }
    return listPage(sess, focusId);
  });

  app.get(`${APPROVAL_PAGE_PATH}/login`, (c) => {
    const focusId = focusParam(c);
    const next = new URL(rawRequest(c).url).searchParams.get("next") === "activity" ? "activity" : undefined;
    const state = crypto.randomBytes(32).toString("base64url");
    const { verifier, challenge } = pkcePair();
    const login: LoginState = {
      state,
      verifier,
      exp: nowSec() + LOGIN_TTL_SECONDS,
      ...(focusId ? { focusId } : next ? { next } : {}),
    };
    const url = new URL(deps.authorizationEndpoint);
    for (const [k, v] of Object.entries(deps.extraAuthParams ?? {})) url.searchParams.set(k, v);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", config.clientId);
    url.searchParams.set("redirect_uri", redirectUri);
    url.searchParams.set("scope", config.scopes);
    url.searchParams.set("state", state);
    url.searchParams.set("code_challenge", challenge);
    url.searchParams.set("code_challenge_method", "S256");
    url.searchParams.set("max_age", String(deps.maxAuthAgeSeconds));
    return redirect(url.toString(), [cookie(LOGIN_COOKIE, keys.seal("login", login), LOGIN_TTL_SECONDS)], 302);
  });

  app.get(`${APPROVAL_PAGE_PATH}/callback`, async (c) => {
    const params = new URL(rawRequest(c).url).searchParams;
    const clearLogin = clearCookie(LOGIN_COOKIE);
    const login = keys.open<LoginState>("login", cookiesOf(c)[LOGIN_COOKIE]);
    const state = params.get("state") ?? "";
    if (!login || !(login.exp > nowSec()) || !state || !timingSafeEqualStr(state, login.state)) {
      deps.log("approval_page_signin_refused", { reason: "state" });
      return signInPage(
        400,
        "The sign-in could not be verified (it expired or started in another browser). Try again.",
        undefined,
        [clearLogin]
      );
    }
    const error = params.get("error");
    if (error) {
      deps.log("approval_page_signin_refused", { reason: "idp_error", error: error.slice(0, 64) });
      return signInPage(400, `Sign-in did not complete (${error.slice(0, 64)}).`, login.focusId, [clearLogin]);
    }
    const code = params.get("code");
    if (!code || code.length > 4096) {
      return signInPage(400, "Sign-in did not return a code. Try again.", login.focusId, [clearLogin]);
    }

    let accessToken: string | undefined;
    try {
      const body = new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: redirectUri,
        code_verifier: login.verifier,
        client_id: config.clientId,
      });
      const headers: Record<string, string> = {
        "content-type": "application/x-www-form-urlencoded",
        accept: "application/json",
      };
      if (config.clientSecret) {
        const basic = `${encodeURIComponent(config.clientId)}:${encodeURIComponent(config.clientSecret)}`;
        headers.authorization = `Basic ${Buffer.from(basic, "utf8").toString("base64")}`;
      }
      const res = await doFetch(deps.tokenEndpoint, {
        method: "POST",
        headers,
        body: body.toString(),
        redirect: "error",
        signal: AbortSignal.timeout(10_000),
      });
      const json = (await res.json().catch(() => ({}))) as { access_token?: unknown; error?: unknown };
      if (res.ok && typeof json.access_token === "string") {
        accessToken = json.access_token;
      } else {
        deps.log("approval_page_signin_refused", {
          reason: "token_endpoint",
          status: res.status,
          error: String(json.error ?? "").slice(0, 64),
        });
      }
    } catch (err: any) {
      deps.log("approval_page_signin_refused", {
        reason: "token_endpoint",
        detail: String(err?.message ?? err).slice(0, 200),
      });
    }
    if (!accessToken) {
      return signInPage(502, "The identity provider did not issue a token. Try again.", login.focusId, [clearLogin]);
    }

    const auth = await deps.verifyAccessToken(accessToken).catch(() => null);
    const azp = auth?.payload.azp ?? auth?.payload.client_id;
    if (!auth || (typeof azp === "string" && azp !== config.clientId)) {
      deps.log("approval_page_signin_refused", { reason: auth ? "wrong_client" : "token_invalid" });
      return signInPage(
        403,
        "The token from the identity provider was not accepted by this gateway (issuer, audience, signature or client).",
        login.focusId,
        [clearLogin]
      );
    }
    const tokenExp = Number(auth.payload.exp);
    const exp = Math.min(Number.isFinite(tokenExp) ? tokenExp : nowSec() + 300, nowSec() + MAX_SESSION_SECONDS);
    const sealed = keys.seal("session", { at: accessToken, exp } satisfies SessionState);
    if (sealed.length > 3800) {
      return signInPage(
        500,
        "The access token is too large to keep in a cookie; ask an administrator to trim its claims.",
        login.focusId,
        [clearLogin]
      );
    }
    deps.log("approval_page_signin", { principal: deps.whoami({ auth }).principal });
    const landing =
      login.next === "activity"
        ? ACTIVITY_PATH
        : `${APPROVAL_PAGE_PATH}${login.focusId ? `?id=${login.focusId}#${login.focusId}` : ""}`;
    return redirect(landing, [
      clearLogin,
      cookie(SESSION_COOKIE, sealed, exp - nowSec()),
    ]);
  });

  if (deps.activity) {
    const activity = deps.activity;
    app.get(ACTIVITY_PATH, async (c) => {
      const sess = await session(c);
      if (!sess) {
        const hadCookie = Boolean(cookiesOf(c)[SESSION_COOKIE]);
        return signInPage(
          200,
          hadCookie ? "Your session has ended. Sign in again." : undefined,
          undefined,
          hadCookie ? [clearCookie(SESSION_COOKIE)] : [],
          "activity"
        );
      }
      const ctx = { auth: sess.auth };
      const who = deps.whoami(ctx);
      const header = { principal: who.principal, role: who.role, csrf: keys.csrfFor(sess.token) };
      const nav = navFor(sess.auth, "activity");
      const result = await activity(ctx, new URL(rawRequest(c).url).searchParams);
      if (!result.ok) {
        return html(
          403,
          renderShell("Not allowed", `<p class="notice err">${escapeHtml(result.message)}</p>`, header, {
            ...nav,
            showActivity: false,
          })
        );
      }
      return html(200, renderShell("Activity", result.body, header, nav));
    });
  }

  app.post(`${APPROVAL_PAGE_PATH}/decide`, async (c) => {
    if (!sameOrigin(c)) return refused("Request refused: it did not come from this page.");
    const sess = await session(c);
    if (!sess) return signInPage(401, "Your session has ended. Sign in again.", undefined, [clearCookie(SESSION_COOKIE)]);
    const form = await readForm(c);
    if (!form || !keys.csrfValid(sess.token, form.get("csrf"))) {
      return refused("Request refused: the form token is missing or invalid. Reload the page and try again.");
    }
    const approvalId = form.get("approval_id");
    const decision = form.get("decision");
    if (!isApprovalId(approvalId) || (decision !== "approve" && decision !== "deny")) {
      return listPage(sess, undefined, { kind: "err", text: "Unknown request or decision." });
    }
    const reason = (form.get("reason") ?? "").trim().slice(0, 500) || undefined;
    const result = await deps.decide(
      decision === "approve" ? "approved" : "denied",
      { approval_id: approvalId, ...(reason ? { reason } : {}) },
      { auth: sess.auth }
    );
    const text = result.content[0]?.text ?? "";
    const notice = result.isError
      ? { kind: "err" as const, text: text.slice(0, 600) }
      : {
          kind: "ok" as const,
          text: `${decision === "approve" ? "Approved" : "Denied"} ${approvalId}.${
            decision === "approve" ? " The requester can now retry with this approval_id." : ""
          }`,
        };
    return listPage(sess, undefined, notice);
  });

  app.post(`${APPROVAL_PAGE_PATH}/logout`, async (c) => {
    if (!sameOrigin(c)) return refused("Request refused: it did not come from this page.");
    const sess = await session(c);
    if (sess) {
      const form = await readForm(c);
      if (!form || !keys.csrfValid(sess.token, form.get("csrf"))) {
        return refused("Request refused: the form token is missing or invalid.");
      }
    }
    return redirect(APPROVAL_PAGE_PATH, [clearCookie(SESSION_COOKIE)]);
  });
}
