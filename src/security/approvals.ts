/**
 * Human approval for sensitive queries, and break-glass (Phase 2 M2).
 *
 * A matching rule holds the query and returns an approval id. The caller
 * retries with that id once the request is approved. Each approval is bound to
 * one exact request (tool, SQL, parameters, user, agent, tenant and grant),
 * expires, and can be used once: consumption is an atomic state change, in
 * memory or in Redis, so two replicas cannot both run an approved query.
 */
import crypto from "node:crypto";
import type { ApprovalLevel } from "../policy/schema.js";
import type { ResolvedApprovalRule } from "../policy/loader.js";

export const LEVEL_ORDER: Record<ApprovalLevel, number> = {
  confirm: 1,
  user_step_up: 2,
  second_person: 3,
};

export interface ApprovalRuleInput {
  baseRole: string;
  agentId?: string;
  tablesAccessed: readonly string[];
  /** Effective LIMIT of the query. */
  rowLimit?: number;
  /** The query reads raw PII columns. */
  readsPii: boolean;
  now?: Date;
}

export interface RuleMatch {
  level: ApprovalLevel;
  rules: string[];
}

const WEEKDAY_INDEX: Record<string, string> = {
  Mon: "mon",
  Tue: "tue",
  Wed: "wed",
  Thu: "thu",
  Fri: "fri",
  Sat: "sat",
  Sun: "sun",
};

/** True when `now` falls outside the weekly window, in the window's time zone. */
export function isOutsideHours(
  window: { start: string; end: string; timezone: string; days: readonly string[] },
  now: Date = new Date()
): boolean {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: window.timezone,
    weekday: "short",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  }).formatToParts(now);
  const get = (type: string) => parts.find((p) => p.type === type)?.value ?? "";
  const day = WEEKDAY_INDEX[get("weekday")] ?? "";
  const minutes = Number(get("hour")) * 60 + Number(get("minute"));
  const toMin = (hhmm: string) => Number(hhmm.slice(0, 2)) * 60 + Number(hhmm.slice(3, 5));
  const start = toMin(window.start);
  const end = toMin(window.end);
  const inDay = window.days.includes(day);
  const inTime = start <= end ? minutes >= start && minutes < end : minutes >= start || minutes < end;
  return !(inDay && inTime);
}

function ruleMatches(rule: ResolvedApprovalRule, input: ApprovalRuleInput): boolean {
  const w = rule.when;
  if (w.tables && !w.tables.some((t) => input.tablesAccessed.includes(t))) return false;
  if (w.agents) {
    if (!input.agentId) return false;
    if (!w.agents.includes("*") && !w.agents.includes(input.agentId)) return false;
  }
  if (w.roles && !w.roles.includes(input.baseRole)) return false;
  if (w.rowLimitAbove !== undefined && !((input.rowLimit ?? Infinity) > w.rowLimitAbove)) {
    return false;
  }
  if (w.pii !== undefined && w.pii !== input.readsPii) return false;
  if (w.outsideHours && !isOutsideHours(w.outsideHours, input.now)) return false;
  return true;
}

/** The strictest level among matching rules, or null when none match. */
export function evaluateApprovalRules(
  rules: readonly ResolvedApprovalRule[],
  input: ApprovalRuleInput
): RuleMatch | null {
  let level: ApprovalLevel | null = null;
  const names: string[] = [];
  for (const rule of rules) {
    if (!ruleMatches(rule, input)) continue;
    names.push(rule.name);
    if (!level || LEVEL_ORDER[rule.level] > LEVEL_ORDER[level]) level = rule.level;
  }
  return level ? { level, rules: names } : null;
}

export interface ApprovalBinding {
  tool: string;
  sql: string;
  params?: unknown;
  principal: string;
  agentId?: string;
  tenantId?: string;
  grantKey: string;
}

/** Hash of everything an approval covers; any change needs a new approval. */
export function bindingHash(b: ApprovalBinding): string {
  return crypto
    .createHash("sha256")
    .update(
      JSON.stringify([
        b.tool,
        b.sql.trim(),
        b.params ?? null,
        b.principal,
        b.agentId ?? null,
        b.tenantId ?? null,
        b.grantKey,
      ]),
      "utf8"
    )
    .digest("hex");
}

export type ApprovalStatus = "pending" | "approved" | "denied" | "consumed";

export interface ApprovalRecord {
  id: string;
  status: ApprovalStatus;
  level: ApprovalLevel;
  rules: string[];
  tool: string;
  /** Redacted, length-capped preview for approvers. */
  queryPreview: string;
  binding: string;
  requester: {
    subject?: string;
    principal: string;
    baseRole: string;
    agentId?: string;
    tenantId?: string;
  };
  createdAt: number;
  expiresAt: number;
  decidedBy?: string;
  decidedAt?: number;
  reason?: string;
}

export interface BreakGlassRecord {
  principal: string;
  reason: string;
  startedAt: number;
  expiresAt: number;
}

export interface ApprovalStore {
  readonly kind: "memory" | "redis";
  create(record: ApprovalRecord): Promise<void>;
  get(id: string): Promise<ApprovalRecord | null>;
  /** pending -> approved/denied, only if still pending and unexpired. Returns the updated record. */
  decide(
    id: string,
    status: "approved" | "denied",
    by: string,
    reason: string | undefined,
    now: number
  ): Promise<ApprovalRecord | null>;
  /**
   * Single use: approved -> consumed, atomically, only if the binding matches
   * and the approval is unexpired. Also accepts `pending` when `allowPending`
   * (the weak `confirm` level, which the requester's client confirms itself).
   */
  consume(id: string, binding: string, now: number, allowPending: boolean): Promise<boolean>;
  listPending(now: number, limit: number, visible?: (record: ApprovalRecord) => boolean): Promise<ApprovalRecord[]>;
  /** Starts break-glass for a principal unless one is already active. */
  startBreakGlass(record: BreakGlassRecord): Promise<boolean>;
  getBreakGlass(principal: string, now: number): Promise<BreakGlassRecord | null>;
  close(): Promise<void>;
}

/** 128-bit random approval id. */
export function newApprovalId(): string {
  return `apr_${crypto.randomBytes(16).toString("hex")}`;
}

const MAX_MEMORY_APPROVALS = 10_000;

export class MemoryApprovalStore implements ApprovalStore {
  readonly kind = "memory" as const;
  private readonly approvals = new Map<string, ApprovalRecord>();
  private readonly breakGlass = new Map<string, BreakGlassRecord>();

  private prune(now: number): void {
    for (const [id, r] of this.approvals) {
      // Keep decided records briefly for status lookups, then drop them.
      if (r.expiresAt + 3600_000 < now) this.approvals.delete(id);
    }
    for (const [p, b] of this.breakGlass) if (b.expiresAt <= now) this.breakGlass.delete(p);
  }

  async create(record: ApprovalRecord): Promise<void> {
    this.prune(record.createdAt);
    if (this.approvals.size >= MAX_MEMORY_APPROVALS) {
      throw new Error("Approval store is full; try again later.");
    }
    this.approvals.set(record.id, { ...record, rules: [...record.rules] });
  }

  async get(id: string): Promise<ApprovalRecord | null> {
    const r = this.approvals.get(id);
    return r ? { ...r, rules: [...r.rules] } : null;
  }

  async decide(
    id: string,
    status: "approved" | "denied",
    by: string,
    reason: string | undefined,
    now: number
  ): Promise<ApprovalRecord | null> {
    const r = this.approvals.get(id);
    if (!r || r.status !== "pending" || r.expiresAt <= now) return null;
    r.status = status;
    r.decidedBy = by;
    r.decidedAt = now;
    if (reason) r.reason = reason;
    return { ...r, rules: [...r.rules] };
  }

  async consume(id: string, binding: string, now: number, allowPending: boolean): Promise<boolean> {
    const r = this.approvals.get(id);
    if (!r || r.binding !== binding || r.expiresAt <= now) return false;
    if (r.status === "approved" || (allowPending && r.status === "pending")) {
      r.status = "consumed";
      return true;
    }
    return false;
  }

  async listPending(now: number, limit: number, visible?: (record: ApprovalRecord) => boolean): Promise<ApprovalRecord[]> {
    return [...this.approvals.values()]
      .filter((r) => r.status === "pending" && r.expiresAt > now && (!visible || visible(r)))
      .sort((a, b) => a.createdAt - b.createdAt)
      .slice(0, limit)
      .map((r) => ({ ...r, rules: [...r.rules] }));
  }

  async startBreakGlass(record: BreakGlassRecord): Promise<boolean> {
    const current = this.breakGlass.get(record.principal);
    if (current && current.expiresAt > record.startedAt) return false;
    this.breakGlass.set(record.principal, { ...record });
    return true;
  }

  async getBreakGlass(principal: string, now: number): Promise<BreakGlassRecord | null> {
    const b = this.breakGlass.get(principal);
    return b && b.expiresAt > now ? { ...b } : null;
  }

  async close(): Promise<void> {
    this.approvals.clear();
    this.breakGlass.clear();
  }
}

// --- Redis ------------------------------------------------------------------

// KEYS[1] = approval key. ARGV: 1 = new status, 2 = decider, 3 = reason, 4 = now ms.
const DECIDE_SCRIPT = `
local raw = redis.call('GET', KEYS[1])
if not raw then return false end
local r = cjson.decode(raw)
if r.status ~= 'pending' or tonumber(r.expiresAt) <= tonumber(ARGV[4]) then return false end
r.status = ARGV[1]
r.decidedBy = ARGV[2]
r.decidedAt = tonumber(ARGV[4])
if ARGV[3] ~= '' then r.reason = ARGV[3] end
local out = cjson.encode(r)
redis.call('SET', KEYS[1], out, 'KEEPTTL')
return out
`;

// KEYS[1] = approval key. ARGV: 1 = binding, 2 = now ms, 3 = allow pending (1/0).
const CONSUME_SCRIPT = `
local raw = redis.call('GET', KEYS[1])
if not raw then return 0 end
local r = cjson.decode(raw)
if r.binding ~= ARGV[1] or tonumber(r.expiresAt) <= tonumber(ARGV[2]) then return 0 end
if r.status == 'approved' or (ARGV[3] == '1' and r.status == 'pending') then
  r.status = 'consumed'
  redis.call('SET', KEYS[1], cjson.encode(r), 'KEEPTTL')
  return 1
end
return 0
`;

type MinimalRedis = {
  connect(): Promise<unknown>;
  sendCommand<T = unknown>(args: ReadonlyArray<string>): Promise<T>;
  close?: () => Promise<unknown>;
  quit?: () => Promise<unknown>;
  destroy?: () => void;
  on(event: "error", cb: (err: Error) => void): unknown;
};

export interface RedisApprovalStoreOptions {
  url: string;
  keyPrefix?: string;
  connectTimeoutSeconds?: number;
}

/**
 * Approvals shared by every replica. Decisions and consumption are Lua
 * scripts, so each state change is atomic; keys expire with the approval.
 */
export class RedisApprovalStore implements ApprovalStore {
  readonly kind = "redis" as const;
  private client: MinimalRedis | null = null;
  private connecting: Promise<void> | null = null;
  private readonly prefix: string;

  constructor(private readonly options: RedisApprovalStoreOptions) {
    if (!/^rediss?:\/\//.test(options.url)) {
      throw new Error("RedisApprovalStore: url must start with redis:// or rediss://");
    }
    this.prefix = `${options.keyPrefix ?? "mcpsdb:v1:"}appr:v2:`;
  }

  private async getClient(): Promise<MinimalRedis> {
    if (this.client) {
      if (this.connecting) await this.connecting;
      return this.client;
    }
    const { createClient } = await import("@redis/client");
    if (this.client) return this.getClient();
    const client = createClient({
      url: this.options.url,
      disableOfflineQueue: true,
      socket: {
        connectTimeout: Math.round((this.options.connectTimeoutSeconds ?? 2) * 1000),
        reconnectStrategy: (retries: number) => Math.min(100 * 2 ** retries, 2000),
      },
    }) as unknown as MinimalRedis;
    client.on("error", () => {
      // Surfaced through failed commands.
    });
    this.client = client;
    this.connecting = client.connect().then(
      () => {
        this.connecting = null;
      },
      (err) => {
        this.connecting = null;
        this.client = null;
        client.destroy?.();
        throw err;
      }
    );
    await this.connecting;
    return client;
  }

  private key(id: string) {
    return `${this.prefix}a:${id}`;
  }
  private pendingIndex() {
    return `${this.prefix}pending`;
  }
  private bgKey(principal: string) {
    const digest = crypto.createHash("sha256").update(principal, "utf8").digest("hex").slice(0, 32);
    return `${this.prefix}bg:${digest}`;
  }

  private async cmd<T>(args: string[]): Promise<T> {
    const timeout = Math.round((this.options.connectTimeoutSeconds ?? 2) * 1000);
    let timer: ReturnType<typeof setTimeout> | undefined;
    let expired = false;
    try {
      return await Promise.race([
        this.getClient().then((client) => {
          if (expired) throw new Error("Approval store unavailable");
          return client.sendCommand<T>(args);
        }),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => {
            expired = true;
            reject(new Error("Approval store unavailable"));
          }, timeout);
        }),
      ]);
    } finally {
      clearTimeout(timer);
    }
  }

  private async script<T>(script: string, keys: string[], args: string[]): Promise<T> {
    return this.cmd<T>(["EVAL", script, String(keys.length), ...keys, ...args]);
  }

  async create(record: ApprovalRecord): Promise<void> {
    // Kept an hour past expiry so a late retry gets "expired", not "unknown".
    const ttlMs = Math.max(1000, record.expiresAt - record.createdAt + 3600_000);
    const ok = await this.cmd<string | null>([
      "SET",
      this.key(record.id),
      JSON.stringify(record),
      "PX",
      String(ttlMs),
      "NX",
    ]);
    if (ok !== "OK") throw new Error("Approval id collision; try again.");
    await this.cmd(["ZADD", this.pendingIndex(), String(record.createdAt), record.id]);
  }

  async get(id: string): Promise<ApprovalRecord | null> {
    const raw = await this.cmd<string | null>(["GET", this.key(id)]);
    return raw ? (JSON.parse(raw) as ApprovalRecord) : null;
  }

  async decide(
    id: string,
    status: "approved" | "denied",
    by: string,
    reason: string | undefined,
    now: number
  ): Promise<ApprovalRecord | null> {
    const out = await this.script<string | null>(DECIDE_SCRIPT, [this.key(id)], [
      status,
      by,
      reason ?? "",
      String(now),
    ]);
    if (!out) return null;
    await this.cmd(["ZREM", this.pendingIndex(), id]);
    return JSON.parse(out) as ApprovalRecord;
  }

  async consume(id: string, binding: string, now: number, allowPending: boolean): Promise<boolean> {
    const n = await this.script<number>(CONSUME_SCRIPT, [this.key(id)], [
      binding,
      String(now),
      allowPending ? "1" : "0",
    ]);
    if (Number(n) === 1) {
      await this.cmd(["ZREM", this.pendingIndex(), id]);
      return true;
    }
    return false;
  }

  async listPending(now: number, limit: number, visible?: (record: ApprovalRecord) => boolean): Promise<ApprovalRecord[]> {
    const ids = await this.cmd<string[]>(["ZRANGE", this.pendingIndex(), "0", String(limit * 4)]);
    const out: ApprovalRecord[] = [];
    for (const id of ids) {
      const r = await this.get(id);
      if (!r || r.status !== "pending" || r.expiresAt <= now) {
        await this.cmd(["ZREM", this.pendingIndex(), id]);
        continue;
      }
      if (visible && !visible(r)) continue;
      out.push(r);
      if (out.length >= limit) break;
    }
    return out;
  }

  async startBreakGlass(record: BreakGlassRecord): Promise<boolean> {
    const ttlMs = Math.max(1000, record.expiresAt - record.startedAt);
    const ok = await this.cmd<string | null>([
      "SET",
      this.bgKey(record.principal),
      JSON.stringify(record),
      "PX",
      String(ttlMs),
      "NX",
    ]);
    return ok === "OK";
  }

  async getBreakGlass(principal: string, now: number): Promise<BreakGlassRecord | null> {
    const raw = await this.cmd<string | null>(["GET", this.bgKey(principal)]);
    if (!raw) return null;
    const r = JSON.parse(raw) as BreakGlassRecord;
    return r.expiresAt > now ? r : null;
  }

  async close(): Promise<void> {
    const c = this.client;
    this.client = null;
    if (!c) return;
    try {
      if (c.close) await c.close();
      else if (c.quit) await c.quit();
    } catch {
      c.destroy?.();
    }
  }
}
