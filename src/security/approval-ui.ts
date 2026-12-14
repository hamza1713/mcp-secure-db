/**
 * JSON approval routes and the opt-in local API-key console. OAuth browser
 * sessions belong to approval-page.ts. Links can focus a request but never
 * identify an approver. Decisions always use the MCP authorization path.
 */
import crypto from "node:crypto";
import type { MCPServer } from "mcp-use";
import type { OAuthProvider } from "mcp-use/oauth";
import type { ResolvedPolicy } from "../policy/loader.js";
import type { SecurityContext } from "../types.js";

export interface MagicLinkPayload {
  approvalId: string;
  exp: number; // unix epoch seconds
}

function readApprovalSecret(): string | undefined {
  const v = process.env.MCP_SECURE_DB_APPROVAL_SECRET?.trim();
  return v && v.length >= 16 ? v : undefined;
}

export function getApprovalLinkSecret(): string | undefined {
  return readApprovalSecret();
}

/** Signs a compact base64url HMAC-SHA256 token scoped to one approval ID and expiry. */
export function signApprovalLinkToken(
  payload: MagicLinkPayload,
  secret: string
): string {
  const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = crypto.createHmac("sha256", secret).update(encoded, "utf8").digest("base64url");
  return `${encoded}.${sig}`;
}

/** Verifies an HMAC-SHA256 approval magic-link token in constant time. */
export function verifyApprovalLinkToken(
  token: string,
  secret: string,
  nowMs: number = Date.now()
): { valid: true; payload: MagicLinkPayload } | { valid: false; reason: string } {
  const dot = token.indexOf(".");
  if (dot <= 0 || dot === token.length - 1) {
    return { valid: false, reason: "Malformed approval token." };
  }
  const encoded = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  const expected = crypto.createHmac("sha256", secret).update(encoded, "utf8").digest("base64url");
  const a = Buffer.from(sig, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { valid: false, reason: "Invalid approval token signature." };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8"));
  } catch {
    return { valid: false, reason: "Corrupt approval token payload." };
  }
  if (!parsed || typeof parsed !== "object") {
    return { valid: false, reason: "Invalid approval token payload." };
  }
  const { approvalId, exp } = parsed as Record<string, unknown>;
  if (typeof approvalId !== "string" || !approvalId || typeof exp !== "number") {
    return { valid: false, reason: "Missing fields in approval token." };
  }
  if (nowMs / 1000 > exp) {
    return { valid: false, reason: "Approval link has expired." };
  }
  return { valid: true, payload: { approvalId, exp } };
}

/** Escapes HTML special characters to prevent XSS in server-rendered views. */
export function escapeHtml(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

interface ApprovalResult {
  isError?: boolean;
  content: { text: string }[];
}

export interface ApprovalUiDependencies {
  server: MCPServer;
  mountConsole: boolean;
  policy: ResolvedPolicy;
  oauthProvider?: OAuthProvider<any>;
  clock: () => number;
  resolveCredentials: (explicitToken?: string | null, ctx?: any) => SecurityContext;
  listPending: (ctx: unknown) => Promise<ApprovalResult>;
  decide: (
    decision: "approved" | "denied",
    args: { approval_id: string; reason?: string },
    ctx: unknown
  ) => Promise<ApprovalResult>;
}

const APPROVAL_PAGE_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'";

export function renderApprovalConsoleHtml(options: {
  records: Array<Record<string, unknown>>;
  authenticated: boolean;
  principal?: string;
  focusId?: string;
  authError?: string;
}): string {
  const rowsHtml =
    options.records.length === 0
      ? `<p class="empty">No pending approval requests.</p>`
      : options.records
          .map((r) => {
            const id = escapeHtml(String(r.approval_id ?? ""));
            const level = escapeHtml(String(r.level ?? ""));
            const tool = escapeHtml(String(r.tool ?? ""));
            const query = escapeHtml(String(r.query ?? ""));
            const req = (r.requester ?? {}) as Record<string, unknown>;
            const requester = escapeHtml(String(req.principal ?? "unknown"));
            const role = escapeHtml(String(req.baseRole ?? "unknown"));
            const agent = req.agentId ? ` (agent: ${escapeHtml(String(req.agentId))})` : "";
            const rules = Array.isArray(r.rules) ? r.rules.map((x) => escapeHtml(String(x))).join(", ") : "";
            const expiresAt = escapeHtml(String(r.expires_at ?? ""));
            const highlight = options.focusId === r.approval_id ? " focus" : "";
            return `
            <article class="card${highlight}" data-id="${id}">
              <header class="card-head">
                <span class="badge">${level}</span>
                <code>${id}</code>
                <span class="meta">Expires ${expiresAt}</span>
              </header>
              <div class="meta">Requester: <strong>${requester}</strong> [${role}]${agent} · Tool: <code>${tool}</code> · Rules: ${rules}</div>
              <pre class="sql">${query}</pre>
              <div class="actions">
                <input type="text" class="reason" placeholder="Optional decision reason" aria-label="Decision reason" />
                <button class="btn approve" onclick="decide('${id}','approved',this)">Approve</button>
                <button class="btn deny" onclick="decide('${id}','denied',this)">Deny</button>
              </div>
              <div class="status-msg"></div>
            </article>`;
          })
          .join("\n");

  const authBanner = options.authError
    ? `<div class="alert">${escapeHtml(options.authError)}</div>`
    : options.authenticated
      ? `<div class="ok">Signed in as <strong>${escapeHtml(options.principal ?? "approver")}</strong></div>`
      : `<div class="login-box">
          <p>Enter an API key to load and decide pending requests:</p>
          <div class="actions">
            <input id="bearerInput" type="password" placeholder="Bearer token" />
            <button class="btn approve" onclick="saveBearer()">Authenticate</button>
          </div>
        </div>`;

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>mcp-secure-db · Pending Approvals</title>
  <style>
    body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:24px}
    main{max-width:920px;margin:0 auto}
    h1{margin:0 0 8px;font-size:1.5rem}
    .sub{color:#94a3b8;margin-bottom:20px}
    .card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px;margin-bottom:14px}
    .card.focus{border-color:#38bdf8}
    .card-head{display:flex;gap:10px;align-items:center;margin-bottom:8px;flex-wrap:wrap}
    .badge{background:#7c3aed;color:#fff;padding:2px 8px;border-radius:999px;font-size:.75rem;text-transform:uppercase}
    .meta{color:#cbd5e1;font-size:.875rem;margin-bottom:8px}
    .sql{background:#020617;border:1px solid #334155;padding:10px;border-radius:6px;overflow-x:auto;font-size:.85rem}
    .actions{display:flex;gap:8px;margin-top:10px;flex-wrap:wrap}
    input{flex:1;min-width:200px;background:#0f172a;border:1px solid #475569;color:#f8fafc;padding:8px 10px;border-radius:6px}
    .btn{border:0;border-radius:6px;padding:8px 14px;cursor:pointer;font-weight:600}
    .approve{background:#16a34a;color:#fff}
    .deny{background:#dc2626;color:#fff}
    .alert{background:#7f1d1d;border:1px solid #ef4444;padding:10px 14px;border-radius:8px;margin-bottom:14px}
    .ok{background:#14532d;border:1px solid #22c55e;padding:10px 14px;border-radius:8px;margin-bottom:14px}
    .login-box{background:#1e293b;border:1px solid #334155;padding:14px;border-radius:8px;margin-bottom:16px}
    .status-msg{margin-top:8px;font-size:.85rem;color:#38bdf8}
    .empty{color:#94a3b8}
  </style>
</head>
<body>
  <main>
    <h1>mcp-secure-db · Approval Console</h1>
    <p class="sub">Human-in-the-loop review for sensitive analytical SQL requests.</p>
    ${authBanner}
    <section id="list">${rowsHtml}</section>
  </main>
  <script>
    let bearer = "";
    async function saveBearer(){
      const input=document.getElementById("bearerInput");
      const value=input.value.trim();
      if(!value)return;
      const res=await fetch(location.href,{headers:{authorization:"Bearer "+value}});
      const doc=new DOMParser().parseFromString(await res.text(),"text/html");
      if(!res.ok||!doc.querySelector(".ok")){alert("Authentication failed");return}
      bearer=value;
      input.value="";
      document.querySelector(".login-box").replaceWith(doc.querySelector(".ok"));
      document.getElementById("list").replaceWith(doc.getElementById("list"));
    }
    async function decide(id,decision,btn){
      const card=btn.closest(".card");
      const reason=card.querySelector(".reason").value.trim();
      const msg=card.querySelector(".status-msg");
      const h={"content-type":"application/json"};
      const b=bearer;
      if(b)h["authorization"]="Bearer "+b;
      const res=await fetch("/api/approvals/"+encodeURIComponent(id)+"/decision",{
        method:"POST",headers:h,body:JSON.stringify({decision,reason:reason||undefined})
      });
      const body=await res.json().catch(()=>({}));
      if(res.ok){msg.textContent="Saved: "+decision;card.style.opacity="0.65"}
      else{msg.textContent="Error: "+(body.error||res.status)}
    }
  </script>
</body>
</html>`;
}

/** Registers `/approvals`, `/api/approvals`, and `/api/approvals/:id/decision`. */
export function registerApprovalHttpRoutes(deps: ApprovalUiDependencies): void {
  const { server, oauthProvider, policy, clock, resolveCredentials } = deps;
  const noStore = { "cache-control": "no-store" };

  async function authenticate(c: any) {
    const auth = c.req.header("authorization") ?? "";
    const token = /^Bearer (.+)$/i.exec(auth)?.[1]?.trim();
    if (!token) return null;
    let ctx: unknown;
    if (oauthProvider) {
      try {
        const resource = new URL(oauthProvider.resource ??
          new URL("/mcp", policy.approvals.publicBaseUrl ?? "http://localhost"));
        const info = await oauthProvider.createTokenVerifier(resource).verifyAccessToken(token);
        ctx = { auth: { ...oauthProvider.mapAuthInfo(info), clientId: info.clientId } };
      } catch {
        return null;
      }
    } else {
      if (!policy.approvals.allowNonOauthApprovers) return null;
      ctx = { request: c.req };
    }
    const identity = resolveCredentials(undefined, ctx);
    return identity.authenticated && identity.role !== "unauthenticated" ? { ctx, identity } : null;
  }

  if (deps.mountConsole) {
    server.get("/approvals", async (c: any) => {
      const focusId = c.req.query("id")?.trim() || undefined;
      const hint = c.req.query("token");
      if (hint) {
        const secret = getApprovalLinkSecret();
        const verified = secret && verifyApprovalLinkToken(hint, secret, clock());
        if (!verified || !verified.valid || verified.payload.approvalId !== focusId) {
          return c.text("Invalid or expired review link.", 403, noStore);
        }
      }
      const auth = await authenticate(c);
      const result = auth && await deps.listPending(auth.ctx);
      const allowed = !!result && !result.isError;
      return c.html(renderApprovalConsoleHtml({
        records: allowed ? JSON.parse(result.content[0].text).pending : [],
        authenticated: allowed,
        principal: auth?.identity.principal,
        focusId,
      }), 200, { ...noStore, "content-security-policy": APPROVAL_PAGE_CSP, "referrer-policy": "no-referrer" });
    });
  }

  server.get("/api/approvals", async (c: any) => {
    const auth = await authenticate(c);
    if (!auth) return c.json({ error: "Authentication required." }, 401, noStore);
    const result = await deps.listPending(auth.ctx);
    if (result.isError) return c.json({ error: result.content[0].text }, 403, noStore);
    return c.json(JSON.parse(result.content[0].text), 200, noStore);
  });

  server.post("/api/approvals/:id/decision", async (c: any) => {
    const auth = await authenticate(c);
    if (!auth) return c.json({ error: "Authentication required." }, 401, noStore);
    const body = await c.req.json().catch(() => null);
    if (body?.decision !== "approved" && body?.decision !== "denied") {
      return c.json({ error: "Expected an approved or denied decision." }, 400, noStore);
    }
    const result = await deps.decide(body.decision, {
      approval_id: c.req.param("id"),
      reason: typeof body.reason === "string" ? body.reason : undefined,
    }, auth.ctx);
    const text = result.content[0].text;
    if (result.isError) {
      const status = text.startsWith("ApprovalInvalid: unknown") ? 404 :
        text.startsWith("ApprovalInvalid:") ? 409 : 403;
      return c.json({ error: text }, status, noStore);
    }
    return c.json(JSON.parse(text), 200, noStore);
  });
}
