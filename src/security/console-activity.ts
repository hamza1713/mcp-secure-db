/**
 * Read-only activity view for the web console (/approvals/activity): what agents and
 * people asked, what the gateway allowed, held or blocked and why, and whether the
 * tamper-evident audit chain is intact. Built from audit entries only; it never queries
 * the target database and changes nothing. Pure functions, so they are easy to test;
 * routing and access checks live in approval-page.ts and index.ts.
 */
import type { AuditLogEntry, AuditStatus } from "../types.js";
import { ACTIVITY_PATH, escapeHtml } from "./approval-page.js";

export { ACTIVITY_PATH };
export const MAX_ACTIVITY_ROWS = 200;

export type ActivityView = "all" | "allowed" | "blocked" | "approvals";

export interface ActivityFilters {
  view: ActivityView;
  principal?: string;
  tenant?: string;
  tool?: string;
}

export interface ActivityData {
  /** Most recent first. */
  entries: AuditLogEntry[];
  /** Where the entries came from: the persistent hash-chained file or the in-memory buffer. */
  source: "file" | "memory";
  chain: { valid: boolean; entries: number; algorithm?: string; detail?: string } | null;
  /** Set when the viewer is bound to one tenant and sees only its events. */
  tenantScope?: string;
  generatedAt: string;
}

const BLOCKED: ReadonlySet<AuditStatus> = new Set([
  "BLOCKED_AUTH",
  "BLOCKED_RBAC",
  "BLOCKED_AST",
  "BLOCKED_AUTHORIZER",
  "BLOCKED_RESULT_POLICY",
  "BLOCKED_RATE_LIMIT",
  "DENIED_APPROVAL",
]);
const APPROVAL_STATUSES: ReadonlySet<AuditStatus> = new Set(["PENDING_APPROVAL", "APPROVED", "DENIED_APPROVAL"]);

export type Outcome = "allowed" | "blocked" | "held" | "error" | "system";

export function outcomeOf(status: AuditStatus): Outcome {
  if (status === "SUCCESS" || status === "APPROVED") return "allowed";
  if (BLOCKED.has(status)) return "blocked";
  if (status === "PENDING_APPROVAL") return "held";
  if (status === "ROTATION_ANCHOR") return "system";
  return "error";
}

const STATUS_TEXT: Record<string, string> = {
  SUCCESS: "Allowed",
  APPROVED: "Approved",
  PENDING_APPROVAL: "Held for approval",
  DENIED_APPROVAL: "Approval refused",
  BLOCKED_AUTH: "Blocked: not signed in",
  BLOCKED_RBAC: "Blocked: role",
  BLOCKED_AST: "Blocked: query check",
  BLOCKED_AUTHORIZER: "Blocked: database check",
  BLOCKED_RESULT_POLICY: "Blocked: result check",
  BLOCKED_RATE_LIMIT: "Blocked: budget",
  TIMEOUT: "Timed out",
  ERROR: "Error",
  ROTATION_ANCHOR: "Log rotated",
};

/** Plain-language label for why a call was blocked (rule codes are for engineers). */
export function reasonLabel(e: Pick<AuditLogEntry, "status" | "ruleFired">): string {
  const rule = e.ruleFired?.trim();
  if (!rule) return STATUS_TEXT[e.status] ?? e.status;
  if (STATUS_TEXT[rule]) return STATUS_TEXT[rule];
  if (rule.startsWith("approval:")) return `Approval rule: ${rule.slice("approval:".length).replace(/_/g, " ")}`;
  const text = rule.replace(/_/g, " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** Console page views are recorded as audit entries; keep them out of the counts. */
function isConsoleView(e: AuditLogEntry): boolean {
  return typeof e.tool === "string" && e.tool.startsWith("console:");
}

function clean(value: string | null, max = 200): string | undefined {
  const v = value?.trim();
  return v ? v.slice(0, max) : undefined;
}

export function parseActivityFilters(params: URLSearchParams): ActivityFilters {
  const view = params.get("view");
  return {
    view: view === "allowed" || view === "blocked" || view === "approvals" ? view : "all",
    ...(clean(params.get("principal")) ? { principal: clean(params.get("principal")) } : {}),
    ...(clean(params.get("tenant")) ? { tenant: clean(params.get("tenant")) } : {}),
    ...(clean(params.get("tool")) ? { tool: clean(params.get("tool")) } : {}),
  };
}

export function filterEntries(entries: readonly AuditLogEntry[], f: ActivityFilters): AuditLogEntry[] {
  const has = (field: string | undefined, needle: string | undefined) =>
    !needle || (field ?? "").toLowerCase().includes(needle.toLowerCase());
  return entries.filter((e) => {
    if (e.status === "ROTATION_ANCHOR") return false;
    const o = outcomeOf(e.status);
    if (f.view === "allowed" && o !== "allowed") return false;
    if (f.view === "blocked" && o !== "blocked") return false;
    if (f.view === "approvals" && !APPROVAL_STATUSES.has(e.status)) return false;
    return has(e.principal, f.principal) && has(e.tenantId, f.tenant) && has(e.tool, f.tool);
  });
}

export interface ActivitySummary {
  total: number;
  allowed: number;
  blocked: number;
  held: number;
  errors: number;
  people: number;
  agents: number;
  tenants: Array<[string, number]>;
  topReasons: Array<[string, number]>;
  firstAt?: string;
  lastAt?: string;
}

export function summarize(entries: readonly AuditLogEntry[]): ActivitySummary {
  const calls = entries.filter((e) => e.status !== "ROTATION_ANCHOR" && !isConsoleView(e));
  const count = (o: Outcome) => calls.filter((e) => outcomeOf(e.status) === o).length;
  const tally = (keys: string[]) => {
    const m = new Map<string, number>();
    for (const k of keys) m.set(k, (m.get(k) ?? 0) + 1);
    return [...m.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  };
  const blocked = calls.filter((e) => outcomeOf(e.status) === "blocked");
  return {
    total: calls.length,
    allowed: count("allowed"),
    blocked: blocked.length,
    held: count("held"),
    errors: count("error"),
    people: new Set(calls.filter((e) => e.principal && e.principal !== "unauthenticated").map((e) => e.principal)).size,
    agents: new Set(calls.map((e) => e.agentId).filter(Boolean)).size,
    tenants: tally(calls.map((e) => e.tenantId ?? "(none)")).slice(0, 8),
    topReasons: tally(blocked.map(reasonLabel)).slice(0, 5),
    ...(calls.length ? { firstAt: calls[calls.length - 1].timestamp, lastAt: calls[0].timestamp } : {}),
  };
}

const VIEWS: Array<[ActivityView, string]> = [
  ["all", "All"],
  ["blocked", "Blocked"],
  ["approvals", "Approvals"],
  ["allowed", "Allowed"],
];

function shortTime(iso: string | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toISOString().replace("T", " ").slice(0, 19) + "Z";
}

function pill(status: AuditStatus): string {
  const o = outcomeOf(status);
  const cls = o === "allowed" ? "ok" : o === "blocked" ? "bad" : o === "held" ? "warn" : "";
  return `<span class="pill ${cls}">${escapeHtml(STATUS_TEXT[status] ?? status)}</span>`;
}

function who(e: AuditLogEntry): string {
  const agent = e.agentId ? `<br><span class="muted">via agent ${escapeHtml(e.agentId)}</span>` : "";
  return `${escapeHtml(e.principal)}<br><span class="muted">${escapeHtml(e.role)}</span>${agent}`;
}

function querySnippet(q: string): string {
  const one = q.replace(/\s+/g, " ").trim();
  return escapeHtml(one.length > 220 ? `${one.slice(0, 220)}…` : one);
}

function card(label: string, value: string | number, cls = ""): string {
  return `<div class="stat ${cls}"><div class="n">${escapeHtml(value)}</div><div class="muted">${escapeHtml(label)}</div></div>`;
}

function filterQuery(f: ActivityFilters, view: ActivityView): string {
  const p = new URLSearchParams({ view });
  if (f.principal) p.set("principal", f.principal);
  if (f.tenant) p.set("tenant", f.tenant);
  if (f.tool) p.set("tool", f.tool);
  return `${ACTIVITY_PATH}?${escapeHtml(p.toString())}`;
}

export function renderActivity(data: ActivityData, filters: ActivityFilters): string {
  const s = summarize(data.entries);
  const rows = filterEntries(data.entries, filters).slice(0, MAX_ACTIVITY_ROWS);
  const chain = data.chain
    ? data.chain.valid
      ? `<span class="pill ok">Intact</span> ${escapeHtml(data.chain.entries)} entries verified${
          data.chain.algorithm ? ` (${escapeHtml(data.chain.algorithm)})` : ""
        }`
      : `<span class="pill bad">Verification failed</span> ${escapeHtml(data.chain.detail ?? "")}`
    : `<span class="muted">Not available: persistent audit log is off.</span>`;
  const scope = data.tenantScope
    ? `<p class="notice">You see events for tenant <strong>${escapeHtml(data.tenantScope)}</strong> only.</p>`
    : "";
  const window =
    s.firstAt && s.lastAt
      ? `Last ${escapeHtml(s.total)} calls, ${escapeHtml(shortTime(s.firstAt))} to ${escapeHtml(shortTime(s.lastAt))}`
      : "No calls recorded yet";

  const reasons = s.topReasons.length
    ? `<ul class="plain">${s.topReasons.map(([r, n]) => `<li><strong>${escapeHtml(n)}</strong> ${escapeHtml(r)}</li>`).join("")}</ul>`
    : `<p class="muted">Nothing blocked in this window.</p>`;
  const tenants = s.tenants.length
    ? `<ul class="plain">${s.tenants.map(([t, n]) => `<li><strong>${escapeHtml(n)}</strong> ${escapeHtml(t)}</li>`).join("")}</ul>`
    : `<p class="muted">No calls yet.</p>`;

  const tabs = VIEWS.map(
    ([v, label]) =>
      `<a class="tab${filters.view === v ? " current" : ""}" href="${filterQuery(filters, v)}">${escapeHtml(label)}</a>`
  ).join("");

  const table = rows.length
    ? `<div class="scroll"><table><thead><tr><th>Time</th><th>Outcome</th><th>Who</th><th>Tenant</th><th>Tool</th><th>Request</th></tr></thead><tbody>${rows
        .map((e) => {
          const why = e.reason || e.ruleFired;
          const outcome = `${pill(e.status)}${
            e.rowCount !== undefined && outcomeOf(e.status) === "allowed" && !isConsoleView(e)
              ? `<div class="muted">${escapeHtml(e.rowCount)} rows</div>`
              : ""
          }`;
          return `<tr><td class="nowrap">${escapeHtml(shortTime(e.timestamp))}</td><td>${outcome}</td><td>${who(e)}</td><td>${escapeHtml(
            e.tenantId ?? ""
          )}</td><td>${escapeHtml(e.tool ?? "")}</td><td><code>${querySnippet(e.query)}</code>${
            why ? `<div class="muted why">${escapeHtml(String(why).slice(0, 300))}</div>` : ""
          }</td></tr>`;
        })
        .join("")}</tbody></table></div>`
    : `<p class="muted">No events match these filters.</p>`;

  return `${scope}
<section class="stats">
${card("calls", s.total)}${card("allowed", s.allowed, "ok")}${card("blocked", s.blocked, "bad")}${card("held for approval", s.held, "warn")}${card("people", s.people)}${card("agents", s.agents)}
</section>
<p class="muted">${window}. Source: ${data.source === "file" ? "tamper-evident audit log" : "in-memory buffer (this replica only)"}. Generated ${escapeHtml(shortTime(data.generatedAt))}.</p>
<section class="cols">
<div class="card"><h2>Audit chain</h2><p>${chain}</p></div>
<div class="card"><h2>Why calls were blocked</h2>${reasons}</div>
<div class="card"><h2>Calls by tenant</h2>${tenants}</div>
</section>
<section class="card">
<h2>Events</h2>
<nav class="tabs">${tabs}</nav>
<form class="filters" method="get" action="${ACTIVITY_PATH}">
<input type="hidden" name="view" value="${escapeHtml(filters.view)}">
<input type="text" name="principal" value="${escapeHtml(filters.principal ?? "")}" placeholder="Person" aria-label="Person">
<input type="text" name="tenant" value="${escapeHtml(filters.tenant ?? "")}" placeholder="Tenant" aria-label="Tenant">
<input type="text" name="tool" value="${escapeHtml(filters.tool ?? "")}" placeholder="Tool" aria-label="Tool">
<button type="submit">Filter</button>
</form>
${table}
${rows.length === MAX_ACTIVITY_ROWS ? `<p class="muted">Showing the newest ${MAX_ACTIVITY_ROWS}; narrow the filters to see more.</p>` : ""}
</section>`;
}
