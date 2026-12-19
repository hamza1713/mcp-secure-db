import fs from "node:fs";
import path from "node:path";
import YAML from "yaml";
import { BuiltinRole, ColumnMetadata, TableMetadata, UserRole } from "../types.js";
import { grantKeyFor } from "../security/identity.js";
import { parseObjectName, parseTransformKey } from "../security/object-names.js";
import {
  COMPANY_ROLE_ALLOWED_TABLES,
  DEFAULT_ROLE_ALLOWED_TABLES,
  SQL_LIMITS,
  TABLE_PII_COLUMNS,
} from "../security/policy.js";
import {
  COMPANY_TABLE_METADATA,
  DEFAULT_TABLE_METADATA,
} from "../database/seed.js";
import {
  DEFAULT_RATE_LIMITS,
  DEFAULT_VALIDATION_RATE_LIMITS,
  RateLimitTierConfig,
} from "../security/rate-limiter.js";
import {
  ApprovalLevel,
  PiiTransformKind,
  BUILTIN_ROLE_NAMES,
  PolicyFile,
  PolicyFileSchema,
  TemplatePolicy,
} from "./schema.js";

export interface IntrospectedColumn {
  name: string;
  type: string;
}

export interface IntrospectedTable {
  name: string;
  schema?: string;
  rowCount: number;
  columns: IntrospectedColumn[];
  description?: string;
}

function rolesWhere(
  roles: Record<string, ResolvedRolePolicy>,
  predicate: (role: ResolvedRolePolicy) => boolean
): string[] {
  return Object.entries(roles)
    .filter(([, def]) => predicate(def))
    .map(([name]) => name);
}

export interface GrantDefinition {
  baseRole: string;
  agentId?: string;
  /** Effective permissions: the base role, narrowed by the agent's entry. */
  policy: ResolvedRolePolicy;
  /** Tool allowlist from the agent entry; undefined means the role's tools. */
  tools?: readonly string[];
}

export interface ResolvedAgentPolicy {
  roles?: readonly string[];
  maxRole?: string;
  tables?: readonly string[];
  tools?: readonly string[];
  allowPii: boolean;
  piiMode: "block" | "transform";
  aggregateOnly: boolean;
  canReadAudit: boolean;
  bypassTenantRequirement: boolean;
  rateLimit?: RateLimitTierConfig;
  validationRateLimit?: RateLimitTierConfig;
  allowStandalone: boolean;
  standaloneRole?: string;
  pgRoleFor: Record<string, string>;
}

export interface ResolvedAgentIdentity {
  /** False when the policy has neither `agents` nor `agent_identity`: no agent handling. */
  enabled: boolean;
  claimOrder: ReadonlyArray<"act" | "azp" | "client_id">;
  unknown: "deny" | "as_user";
  maxActDepth: number;
  directClients: readonly string[];
}

export const DISABLED_AGENT_IDENTITY: ResolvedAgentIdentity = Object.freeze({
  enabled: false,
  claimOrder: Object.freeze(["act", "azp", "client_id"] as const),
  unknown: "as_user" as const,
  maxActDepth: 4,
  directClients: Object.freeze([] as string[]),
});

function minTier(
  a: RateLimitTierConfig,
  b: RateLimitTierConfig | undefined
): RateLimitTierConfig {
  if (!b) return { ...a };
  return {
    maxQueriesPerMinute: Math.min(a.maxQueriesPerMinute, b.maxQueriesPerMinute),
    maxRowsPerHour: Math.min(a.maxRowsPerHour, b.maxRowsPerHour),
  };
}

/**
 * The effective permissions of `agent` acting for a user with `role`: every
 * capability is the intersection of the two, so an agent can only narrow.
 *
 * PostgreSQL role: `pg_role_for` when set; otherwise the `max_role`'s pg_role
 * when that role's grants sit entirely inside the user's (so the database
 * enforces the narrower set too); otherwise the user's pg_role, with the
 * narrower table list enforced by the validator and the SQLite authorizer.
 */
export function intersectAgentGrant(
  roleName: string,
  role: ResolvedRolePolicy,
  agent: ResolvedAgentPolicy,
  roles: Record<string, ResolvedRolePolicy>
): ResolvedRolePolicy {
  const max = agent.maxRole ? roles[agent.maxRole] : undefined;
  const ceiling = new Set<string>(
    max ? [...max.tables, ...max.views] : [...role.tables, ...role.views]
  );
  const agentTables = agent.tables ? new Set(agent.tables) : undefined;
  const keep = (t: string) => ceiling.has(t) && (!agentTables || agentTables.has(t));

  const roleObjects = new Set<string>([...role.tables, ...role.views]);
  const maxNested =
    max !== undefined &&
    [...max.tables, ...max.views].every((t) => roleObjects.has(t)) &&
    (!max.allowPii || role.allowPii) &&
    max.pgRole.length > 0;

  const pgRoleFor = Object.hasOwn(agent.pgRoleFor, roleName)
    ? agent.pgRoleFor[roleName]
    : undefined;

  return {
    tables: role.tables.filter(keep),
    views: role.views.filter(keep),
    pgRole: pgRoleFor ?? (maxNested ? max.pgRole : role.pgRole),
    allowPii: role.allowPii && agent.allowPii && (max ? max.allowPii : true),
    canReadAudit: role.canReadAudit && agent.canReadAudit && (max ? max.canReadAudit : true),
    bypassTenantRequirement:
      role.bypassTenantRequirement &&
      agent.bypassTenantRequirement &&
      (max ? max.bypassTenantRequirement : true),
    rank: role.rank,
    // Masked PII when both sides permit at least masking, and raw access is not granted.
    piiTransform:
      !(role.allowPii && agent.allowPii && (max ? max.allowPii : true)) &&
      (role.allowPii || role.piiTransform) &&
      (agent.allowPii || agent.piiMode === "transform") &&
      (max ? max.allowPii || max.piiTransform : true),
    // Aggregate-only narrows, so either side can impose it.
    aggregateOnly: role.aggregateOnly || agent.aggregateOnly || (max ? max.aggregateOnly : false),
    // Approving and break-glass are for people, never for an agent acting for one.
    canApprove: false,
    canBreakGlass: false,
    rateLimit: minTier(max ? minTier(role.rateLimit, max.rateLimit) : role.rateLimit, agent.rateLimit),
    validationRateLimit: minTier(
      max ? minTier(role.validationRateLimit, max.validationRateLimit) : role.validationRateLimit,
      agent.validationRateLimit
    ),
  };
}

/**
 * Precomputes every grant key: one per role, plus one per (role, agent) pair
 * the policy allows. Enforcement then looks up a single string per call.
 */
export function deriveGrants(
  roles: Record<string, ResolvedRolePolicy>,
  agents: Record<string, ResolvedAgentPolicy> = {}
): Record<string, GrantDefinition> {
  const grants: Record<string, GrantDefinition> = Object.create(null);
  for (const [name, role] of Object.entries(roles)) {
    grants[grantKeyFor(name)] = { baseRole: name, policy: role };
  }
  for (const [agentId, agent] of Object.entries(agents)) {
    const forRoles = new Set(agent.roles ?? Object.keys(roles));
    if (agent.allowStandalone && agent.standaloneRole) forRoles.add(agent.standaloneRole);
    for (const roleName of forRoles) {
      if (!Object.hasOwn(roles, roleName)) continue;
      grants[grantKeyFor(roleName, agentId)] = {
        baseRole: roleName,
        agentId,
        policy: intersectAgentGrant(roleName, roles[roleName], agent, roles),
        ...(agent.tools ? { tools: agent.tools } : {}),
      };
    }
  }
  return grants;
}

/** Grant key for (role, agent), or undefined when the policy derived none. */
export function findGrant(
  policy: Pick<ResolvedPolicy, "grants">,
  role: string,
  agentId?: string
): string | undefined {
  const key = grantKeyFor(role, agentId);
  return Object.hasOwn(policy.grants, key) ? key : undefined;
}

/** Per-grant permissions (base roles and agent grants). */
export function grantPoliciesOf(
  grants: Record<string, GrantDefinition>
): Record<string, ResolvedRolePolicy> {
  const out: Record<string, ResolvedRolePolicy> = {};
  for (const [key, grant] of Object.entries(grants)) out[key] = grant.policy;
  return out;
}

/**
 * Fails startup if a grant key is missing from any role-keyed enforcement map,
 * so a lookup can never silently fall back to "no entry".
 */
export function assertGrantsRegistered(policy: ResolvedPolicy): void {
  const maps: Array<[string, Record<string, unknown>]> = [
    ["roleAllowedTables", policy.roleAllowedTables],
    ["rateLimits", policy.rateLimits],
    ["validationRateLimits", policy.validationRateLimits],
  ];
  for (const [key, grant] of Object.entries(policy.grants)) {
    if (!Object.hasOwn(policy.roles, grant.baseRole)) {
      throw new Error(`Policy grant '${key}' names unknown role '${grant.baseRole}'.`);
    }
    for (const [name, map] of maps) {
      if (!Object.hasOwn(map, key)) {
        throw new Error(`Policy grant '${key}' is missing from ${name}.`);
      }
    }
  }
}

export interface ResolvedRolePolicy {
  tables: readonly string[];
  views: readonly string[];
  pgRole: string;
  allowPii: boolean;
  /** Explicit opt-out of tenant_isolation.require_tenant_id (never implied by role name). */
  bypassTenantRequirement: boolean;
  /** May read the security audit log tool and /metrics. */
  canReadAudit: boolean;
  /** Precedence when one identity maps to several roles (highest wins). */
  rank: number;
  rateLimit: RateLimitTierConfig;
  validationRateLimit: RateLimitTierConfig;
  /** Without raw PII access: return pii.transforms columns masked/tokenized. */
  piiTransform: boolean;
  /** Protected tables (aggregates.tables) only through k-thresholded aggregates. */
  aggregateOnly: boolean;
  /** May approve other people's queries. Never set on an agent grant. */
  canApprove: boolean;
  /** May switch on break-glass for their own direct queries. Never set on an agent grant. */
  canBreakGlass: boolean;
}

export interface ResolvedApprovalRule {
  name: string;
  level: ApprovalLevel;
  when: {
    tables?: readonly string[];
    agents?: readonly string[];
    roles?: readonly string[];
    rowLimitAbove?: number;
    pii?: boolean;
    outsideHours?: { start: string; end: string; timezone: string; days: readonly string[] };
  };
}

export interface ResolvedApprovals {
  /** False when the policy has no approvals section and break-glass is off. */
  enabled: boolean;
  rules: readonly ResolvedApprovalRule[];
  ttlSeconds: number;
  approverClients: readonly string[];
  maxAuthAgeSeconds: number;
  allowNonOauthApprovers: boolean;
  notifyOnPending: boolean;
  publicBaseUrl?: string;
  magicLinkTtlSeconds: number;
}

export type ResolvedAuditSink =
  | {
      type: "postgres";
      schema: string;
      table: string;
      batchSize: number;
      flushIntervalMs: number;
      maxQueueSize: number;
    }
  | {
      type: "webhook";
      urlEnv: string;
      hmacSecretEnv: string;
      batchSize: number;
      flushIntervalMs: number;
      maxQueueSize: number;
      timeoutMs: number;
    };

export interface ResolvedAuditPolicy {
  localJsonl: {
    enabled: boolean;
    path?: string;
  };
  sinks: readonly ResolvedAuditSink[];
  failClosed: boolean;
}

export interface ResolvedAggregatesPolicy {
  minGroupSize: number;
  allowMinMax: boolean;
  noiseMode: "none" | "rounding" | "laplace";
  countRoundingStep: number;
  epsilon: number;
  privacyBudgetPerHour?: number;
  tables: Record<string, string>;
  allowedFilterColumns: Record<string, readonly string[]>;
}

export interface ResolvedBreakGlass {
  enabled: boolean;
  maxTtlSeconds: number;
  minReasonLength: number;
}

export const DISABLED_APPROVALS: ResolvedApprovals = Object.freeze({
  enabled: false,
  rules: Object.freeze([]) as readonly ResolvedApprovalRule[],
  ttlSeconds: 900,
  approverClients: Object.freeze([] as string[]),
  maxAuthAgeSeconds: 600,
  allowNonOauthApprovers: false,
  notifyOnPending: false,
  magicLinkTtlSeconds: 900,
});

export const DEFAULT_AUDIT_POLICY: ResolvedAuditPolicy = Object.freeze({
  localJsonl: Object.freeze({ enabled: true }),
  sinks: Object.freeze([]) as readonly ResolvedAuditSink[],
  failClosed: false,
});

export const DISABLED_BREAK_GLASS: ResolvedBreakGlass = Object.freeze({
  enabled: false,
  maxTtlSeconds: 3600,
  minReasonLength: 15,
});

export interface ResolvedPolicy {
  mode: "file" | "default_demo";
  sourcePath?: string;
  engine: {
    type: "sqlite" | "postgres";
    sqlitePath: string | null;
    connectionStringEnv: string;
    allowedSchemas: string[];
    statementTimeoutMs: number;
    maxConnections: number;
    workerPoolSize: number;
    ssl?: boolean | { rejectUnauthorized?: boolean };
  };
  tenantIsolation: {
    enabled: boolean;
    requireTenantId: boolean;
    pgTenantSetting: string;
    pgPrincipalSetting: string;
  };
  maxResultBytes: number;
  work: import("../security/query-admission.js").WorkLimits;
  adhocSql: {
    enabled: boolean;
    allowedRoles: string[];
    defaultLimit: number;
    maxRows: number;
    maxOffset: number;
  };
  /** Every authenticated role: the built-ins plus custom roles from the policy. */
  roles: Record<string, ResolvedRolePolicy>;
  /**
   * Every internal grant key and the (role, agent) pair it stands for. All
   * role-keyed maps below hold an entry per grant key, so enforcement looks up
   * one string per call. Until agent identity exists each role is its own grant.
   */
  grants: Record<string, GrantDefinition>;
  /** Agents (OAuth clients acting for users) declared in the policy. */
  agents: Record<string, ResolvedAgentPolicy>;
  agentIdentity: ResolvedAgentIdentity;
  approvals: ResolvedApprovals;
  breakGlass: ResolvedBreakGlass;
  roleAllowedTables: Record<UserRole, readonly string[]>;
  /**
   * Every configured view name. Used only to recognise views (catalog membership,
   * CTE shadowing, wildcard checks); it never grants read access.
   */
  extraAllowedViews: string[];
  /** Roles with `allow_pii: true`. */
  piiAccessRoles: string[];
  /** Grant keys that receive pii.transforms columns masked instead of blocked. */
  piiTransformRoles: string[];
  /** Grant keys limited to k-thresholded aggregates on aggregates.tables. */
  aggregateOnlyRoles: string[];
  /** Scanning of returned data for prompt injection, and boundary markers. */
  injectionScan: { mode: "off" | "flag" | "redact" | "block"; boundaryMarkers: boolean };
  /** Minimum group size and aggregate privacy settings (null when the policy has none). */
  aggregates: ResolvedAggregatesPolicy | null;
  /** Durable audit sink and local JSONL settings. */
  audit: ResolvedAuditPolicy;
  /** Roles with `bypass_tenant_requirement: true`. */
  tenantBypassRoles: string[];
  rateLimits: Record<UserRole, RateLimitTierConfig>;
  /** Budgets for verify_query_safety dry runs, per role. */
  validationRateLimits: Record<UserRole, RateLimitTierConfig>;
  rateLimiting: {
    store: "memory" | "redis";
    keyPrefix: string;
    commandTimeoutSeconds: number;
  };
  pii: {
    explicitColumnsByTable: Record<string, Set<string>>;
    autoTagPatternSources: string[];
    autoTagPatterns: RegExp[];
    extraSensitiveSubstrings: string[];
    /** table -> column -> transform kind (lowercase names). */
    transforms: Record<string, Record<string, PiiTransformKind>>;
  };
  templates: TemplatePolicy[];
  seedTableMetadata: Record<string, TableMetadata>;
}

const DEFAULT_PG_ROLE_MAP: Record<BuiltinRole, string> = {
  public_viewer: "mcp_viewer",
  analyst: "mcp_analyst",
  admin: "mcp_admin",
};

/** Defaults for the built-in roles; custom roles start from CUSTOM_ROLE_DEFAULTS. */
const BUILTIN_ROLE_DEFAULTS: Record<
  BuiltinRole,
  { allowPii: boolean; canReadAudit: boolean; rank: number }
> = {
  public_viewer: { allowPii: false, canReadAudit: false, rank: 10 },
  analyst: { allowPii: false, canReadAudit: false, rank: 20 },
  admin: { allowPii: true, canReadAudit: true, rank: 30 },
};
const CUSTOM_ROLE_DEFAULTS = { allowPii: false, canReadAudit: false, rank: 15 };

function isBuiltinRole(name: string): name is BuiltinRole {
  return (BUILTIN_ROLE_NAMES as readonly string[]).includes(name);
}

function toTier(
  cfg: { max_queries_per_minute: number; max_rows_per_hour: number } | undefined,
  fallback: RateLimitTierConfig
): RateLimitTierConfig {
  return cfg
    ? { maxQueriesPerMinute: cfg.max_queries_per_minute, maxRowsPerHour: cfg.max_rows_per_hour }
    : { ...fallback };
}

/** Resolves one role from its policy entry, filling built-in or custom defaults. */
function resolveRole(
  name: string,
  def: PolicyFile["roles"][string] | undefined
): ResolvedRolePolicy {
  const builtin = isBuiltinRole(name);
  const base = builtin ? BUILTIN_ROLE_DEFAULTS[name] : CUSTOM_ROLE_DEFAULTS;
  const fallbackRate = builtin ? DEFAULT_RATE_LIMITS[name] : DEFAULT_RATE_LIMITS.analyst;
  const fallbackValidation = builtin
    ? DEFAULT_VALIDATION_RATE_LIMITS[name]
    : DEFAULT_VALIDATION_RATE_LIMITS.analyst;
  return {
    tables: dedupeLower(def?.tables ?? []),
    views: dedupeLower(def?.views ?? []),
    // Custom roles on postgres must declare pg_role (enforced by the schema);
    // on SQLite the value is unused.
    pgRole: def?.pg_role ?? (builtin ? DEFAULT_PG_ROLE_MAP[name] : ""),
    allowPii: def?.allow_pii ?? base.allowPii,
    bypassTenantRequirement: def?.bypass_tenant_requirement ?? false,
    canReadAudit: def?.can_read_audit ?? base.canReadAudit,
    rank: def?.rank ?? base.rank,
    rateLimit: toTier(def?.rate_limit, fallbackRate),
    validationRateLimit: toTier(def?.validation_rate_limit, fallbackValidation),
    piiTransform: !(def?.allow_pii ?? base.allowPii) && def?.pii_mode === "transform",
    aggregateOnly: def?.aggregate_only ?? false,
    canApprove: def?.can_approve ?? false,
    canBreakGlass: def?.can_break_glass ?? false,
  };
}

function tiersByRole(
  roles: Record<string, ResolvedRolePolicy>,
  pick: (r: ResolvedRolePolicy) => RateLimitTierConfig
): Record<UserRole, RateLimitTierConfig> {
  const out: Record<string, RateLimitTierConfig> = {
    unauthenticated: { ...DEFAULT_RATE_LIMITS.unauthenticated },
  };
  for (const [name, role] of Object.entries(roles)) out[name] = pick(role);
  return out as Record<UserRole, RateLimitTierConfig>;
}

function dedupeLower(items: readonly string[]): string[] {
  return [...new Set(items.map((s) => s.trim().toLowerCase()).filter(Boolean))];
}

function resolveTransforms(
  raw: Record<string, PiiTransformKind>
): Record<string, Record<string, PiiTransformKind>> {
  const out: Record<string, Record<string, PiiTransformKind>> = {};
  for (const [key, kind] of Object.entries(raw)) {
    const { table, column } = parseTransformKey(key);
    if (!table || !column) continue;
    (out[table] ??= {})[column] = kind;
  }
  return out;
}

function resolveApprovals(doc: PolicyFile): ResolvedApprovals {
  const a = doc.approvals;
  if (!a && !doc.break_glass?.enabled) return DISABLED_APPROVALS;
  return {
    enabled: true,
    rules: (a?.rules ?? []).map((r) => ({
      name: r.name,
      level: r.level,
      when: {
        ...(r.when.tables ? { tables: dedupeLower(r.when.tables) } : {}),
        ...(r.when.agents ? { agents: [...r.when.agents] } : {}),
        ...(r.when.roles ? { roles: [...r.when.roles] } : {}),
        ...(r.when.row_limit_above !== undefined ? { rowLimitAbove: r.when.row_limit_above } : {}),
        ...(r.when.pii !== undefined ? { pii: r.when.pii } : {}),
        ...(r.when.outside_hours
          ? {
              outsideHours: {
                start: r.when.outside_hours.start,
                end: r.when.outside_hours.end,
                timezone: r.when.outside_hours.timezone,
                days: [...r.when.outside_hours.days],
              },
            }
          : {}),
      },
    })),
    ttlSeconds: a?.ttl_seconds ?? 900,
    approverClients: [...(a?.approver_clients ?? [])],
    maxAuthAgeSeconds: a?.max_auth_age_seconds ?? 600,
    allowNonOauthApprovers: a?.allow_non_oauth_approvers ?? false,
    notifyOnPending: a?.notify_on_pending ?? true,
    ...(a?.public_base_url ? { publicBaseUrl: a.public_base_url.replace(/\/+$/, "") } : {}),
    magicLinkTtlSeconds: a?.magic_link_ttl_seconds ?? 900,
  };
}

function resolveAuditPolicy(doc: PolicyFile): ResolvedAuditPolicy {
  const a = doc.audit;
  if (!a) return DEFAULT_AUDIT_POLICY;
  return {
    localJsonl: {
      enabled: a.local_jsonl.enabled,
      ...(a.local_jsonl.path ? { path: a.local_jsonl.path } : {}),
    },
    sinks: a.sinks.map((s) =>
      s.type === "postgres"
        ? {
            type: "postgres",
            schema: s.schema.toLowerCase(),
            table: s.table.toLowerCase(),
            batchSize: s.batch_size,
            flushIntervalMs: s.flush_interval_ms,
            maxQueueSize: s.max_queue_size,
          }
        : {
            type: "webhook",
            urlEnv: s.url_env,
            hmacSecretEnv: s.hmac_secret_env,
            batchSize: s.batch_size,
            flushIntervalMs: s.flush_interval_ms,
            maxQueueSize: s.max_queue_size,
            timeoutMs: s.timeout_ms,
          }
    ),
    failClosed: a.fail_closed,
  };
}

export function resolvePolicyObject(
  parsedRaw: unknown,
  baseDir: string,
  sourcePath?: string
): ResolvedPolicy {
  const result = PolicyFileSchema.safeParse(parsedRaw);
  if (!result.success) {
    const issues = result.error.issues
      .map((i) => `${i.path.join(".") || "<root>"}: ${i.message}`)
      .join("; ");
    throw new Error(`PolicyValidationError: ${issues}`);
  }

  const doc: PolicyFile = result.data;
  const resolvedSqlitePath = doc.engine.sqlite_path
    ? path.resolve(baseDir, doc.engine.sqlite_path)
    : null;

  const roles: Record<string, ResolvedRolePolicy> = {};
  for (const name of BUILTIN_ROLE_NAMES) {
    roles[name] = resolveRole(name, doc.roles[name]);
  }
  for (const [name, def] of Object.entries(doc.roles)) {
    if (!isBuiltinRole(name)) roles[name] = resolveRole(name, def);
  }

  const agents: Record<string, ResolvedAgentPolicy> = {};
  for (const [agentId, a] of Object.entries(doc.agents)) {
    agents[agentId] = {
      ...(a.roles ? { roles: [...a.roles] } : {}),
      ...(a.max_role ? { maxRole: a.max_role } : {}),
      ...(a.tables ? { tables: dedupeLower(a.tables) } : {}),
      ...(a.tools ? { tools: [...new Set(a.tools)] } : {}),
      allowPii: a.allow_pii,
      piiMode: a.pii_mode,
      aggregateOnly: a.aggregate_only,
      canReadAudit: a.can_read_audit,
      bypassTenantRequirement: a.bypass_tenant_requirement,
      ...(a.rate_limit ? { rateLimit: toTier(a.rate_limit, DEFAULT_RATE_LIMITS.analyst) } : {}),
      ...(a.validation_rate_limit
        ? {
            validationRateLimit: toTier(
              a.validation_rate_limit,
              DEFAULT_VALIDATION_RATE_LIMITS.analyst
            ),
          }
        : {}),
      allowStandalone: a.allow_standalone,
      ...(a.standalone_role ? { standaloneRole: a.standalone_role } : {}),
      pgRoleFor: { ...(a.pg_role_for ?? {}) },
    };
  }
  const hasAgents = Object.keys(agents).length > 0;
  const agentIdentity: ResolvedAgentIdentity =
    hasAgents || doc.agent_identity
      ? {
          enabled: true,
          claimOrder: [...(doc.agent_identity?.claim_order ?? ["act", "azp", "client_id"])],
          // Once agents are declared, an unlisted agent is denied unless the
          // policy explicitly says to treat it as the user.
          unknown: doc.agent_identity?.unknown ?? (hasAgents ? "deny" : "as_user"),
          maxActDepth: doc.agent_identity?.max_act_depth ?? 4,
          directClients: [...(doc.agent_identity?.direct_clients ?? [])],
        }
      : DISABLED_AGENT_IDENTITY;

  const grants = deriveGrants(roles, agents);
  const grantPolicies = grantPoliciesOf(grants);

  const roleAllowedTables: Record<string, readonly string[]> = { unauthenticated: [] };
  for (const [name, role] of Object.entries(grantPolicies)) {
    roleAllowedTables[name] = dedupeLower([...role.tables, ...role.views]);
  }

  const extraAllowedViews = dedupeLower(
    Object.values(roles).flatMap((role) => role.views)
  );

  const explicitColumnsByTable: Record<string, Set<string>> = {};
  for (const [tbl, cols] of Object.entries(doc.pii.columns)) {
    explicitColumnsByTable[tbl.toLowerCase()] = new Set(dedupeLower(cols));
  }

  const autoTagPatterns = doc.pii.auto_tag_patterns.map(
    (pat) => new RegExp(pat, "i")
  );

  return {
    mode: "file",
    sourcePath,
    engine: {
      type: doc.engine.type,
      sqlitePath: resolvedSqlitePath,
      connectionStringEnv: doc.engine.connection_string_env,
      allowedSchemas: doc.engine.allowed_schemas.map((s) => s.toLowerCase()),
      statementTimeoutMs: doc.engine.statement_timeout_ms,
      maxConnections: doc.engine.max_connections,
      workerPoolSize: doc.engine.worker_pool_size,
      ssl: doc.engine.ssl,
    },
    tenantIsolation: {
      enabled: doc.tenant_isolation.enabled,
      requireTenantId: doc.tenant_isolation.require_tenant_id,
      pgTenantSetting: doc.tenant_isolation.pg_tenant_setting,
      pgPrincipalSetting: doc.tenant_isolation.pg_principal_setting,
    },
    maxResultBytes: doc.results.max_bytes,
    work: doc.work,
    adhocSql: {
      enabled: doc.adhoc_sql.enabled,
      allowedRoles: [...doc.adhoc_sql.allowed_roles],
      defaultLimit: doc.adhoc_sql.default_limit,
      maxRows: doc.adhoc_sql.max_rows,
      maxOffset: doc.adhoc_sql.max_offset,
    },
    roles,
    grants,
    agents,
    agentIdentity,
    approvals: resolveApprovals(doc),
    breakGlass: doc.break_glass
      ? {
          enabled: doc.break_glass.enabled,
          maxTtlSeconds: doc.break_glass.max_ttl_seconds,
          minReasonLength: doc.break_glass.min_reason_length,
        }
      : DISABLED_BREAK_GLASS,
    roleAllowedTables,
    extraAllowedViews,
    piiAccessRoles: rolesWhere(grantPolicies, (r) => r.allowPii),
    piiTransformRoles: rolesWhere(grantPolicies, (r) => r.piiTransform),
    aggregateOnlyRoles: doc.aggregates ? rolesWhere(grantPolicies, (r) => r.aggregateOnly) : [],
    injectionScan: {
      mode: doc.injection_scan?.mode ?? "flag",
      boundaryMarkers: doc.injection_scan?.boundary_markers ?? true,
    },
    aggregates: doc.aggregates
      ? {
          minGroupSize: doc.aggregates.min_group_size,
          allowMinMax: doc.aggregates.allow_min_max,
          noiseMode: doc.aggregates.noise_mode,
          countRoundingStep: doc.aggregates.count_rounding_step,
          epsilon: doc.aggregates.epsilon,
          ...(doc.aggregates.privacy_budget_per_hour !== undefined
            ? { privacyBudgetPerHour: doc.aggregates.privacy_budget_per_hour }
            : {}),
          tables: Object.fromEntries(
            Object.entries(doc.aggregates.tables).map(([t, v]) => [t.toLowerCase(), v.entity_key.toLowerCase()])
          ),
          allowedFilterColumns: Object.fromEntries(
            Object.entries(doc.aggregates.tables)
              .filter(([, v]) => Array.isArray(v.allowed_filter_columns))
              .map(([t, v]) => [
                t.toLowerCase(),
                dedupeLower(v.allowed_filter_columns ?? []),
              ])
          ),
        }
      : null,
    audit: resolveAuditPolicy(doc),
    tenantBypassRoles: rolesWhere(grantPolicies, (r) => r.bypassTenantRequirement),
    rateLimits: tiersByRole(grantPolicies, (role) => role.rateLimit),
    validationRateLimits: tiersByRole(grantPolicies, (role) => role.validationRateLimit),
    rateLimiting: {
      store: doc.rate_limiting.store,
      keyPrefix: doc.rate_limiting.key_prefix,
      commandTimeoutSeconds: doc.rate_limiting.command_timeout_seconds,
    },
    pii: {
      explicitColumnsByTable,
      autoTagPatternSources: [...doc.pii.auto_tag_patterns],
      autoTagPatterns,
      extraSensitiveSubstrings: [...doc.pii.extra_sensitive_substrings],
      transforms: resolveTransforms(doc.pii.transforms),
    },
    templates: doc.templates,
    seedTableMetadata: {},
  };
}

export function loadPolicyFromFile(filePath: string): ResolvedPolicy {
  const absPath = path.resolve(filePath);
  if (!fs.existsSync(absPath)) {
    throw new Error(`PolicyLoadError: policy file not found at '${absPath}'.`);
  }

  const rawText = fs.readFileSync(absPath, "utf8");
  const ext = path.extname(absPath).toLowerCase();

  let parsed: unknown;
  try {
    if (ext === ".json") {
      parsed = JSON.parse(rawText);
    } else {
      parsed = YAML.parse(rawText);
    }
  } catch (err: any) {
    throw new Error(
      `PolicyParseError: failed to parse '${absPath}': ${err.message}`
    );
  }

  return resolvePolicyObject(parsed, path.dirname(absPath), absPath);
}

export function buildDefaultDemoPolicy(
  engineType: "sqlite" | "postgres" = "sqlite",
  sqliteDbPath?: string | null
): ResolvedPolicy {
  const effectiveSqlitePath =
    engineType === "sqlite"
      ? sqliteDbPath ?? process.env.MCP_SECURE_DB_SQLITE_PATH?.trim() ?? null
      : null;
  const useCompany = Boolean(
    engineType === "sqlite" &&
      effectiveSqlitePath &&
      effectiveSqlitePath.length > 0
  );

  const roleTableMap = useCompany
    ? COMPANY_ROLE_ALLOWED_TABLES
    : DEFAULT_ROLE_ALLOWED_TABLES;
  const seedMeta = useCompany ? COMPANY_TABLE_METADATA : DEFAULT_TABLE_METADATA;

  const explicitColumnsByTable: Record<string, Set<string>> = {};
  for (const [tbl, cols] of Object.entries(TABLE_PII_COLUMNS)) {
    if (tbl in seedMeta) {
      explicitColumnsByTable[tbl] = new Set(cols);
    }
  }

  const demoRoles: Record<string, ResolvedRolePolicy> = {};
  for (const name of BUILTIN_ROLE_NAMES) {
    demoRoles[name] = resolveRole(name, { tables: [...roleTableMap[name]], views: [] });
  }

  return {
    mode: "default_demo",
    engine: {
      type: engineType,
      sqlitePath: effectiveSqlitePath ? path.resolve(effectiveSqlitePath) : null,
      connectionStringEnv: "DATABASE_URL",
      allowedSchemas: ["public"],
      statementTimeoutMs: engineType === "postgres" ? 3000 : 5000,
      maxConnections: 10,
      workerPoolSize: 1,
    },
    tenantIsolation: {
      enabled: false,
      requireTenantId: false,
      pgTenantSetting: "app.tenant_id",
      pgPrincipalSetting: "app.principal",
    },
    maxResultBytes: 1024 * 1024,
    work: { max_active: 32, per_principal: 8, deadline_ms: 30000 },
    adhocSql: {
      enabled: true,
      allowedRoles: ["analyst", "admin"],
      defaultLimit: SQL_LIMITS.defaultLimit,
      maxRows: SQL_LIMITS.maxRows,
      maxOffset: SQL_LIMITS.maxOffset,
    },
    roles: demoRoles,
    grants: deriveGrants(demoRoles),
    agents: {},
    agentIdentity: DISABLED_AGENT_IDENTITY,
    approvals: DISABLED_APPROVALS,
    breakGlass: DISABLED_BREAK_GLASS,
    roleAllowedTables: {
      unauthenticated: [],
      public_viewer: [...roleTableMap.public_viewer],
      analyst: [...roleTableMap.analyst],
      admin: [...roleTableMap.admin],
    },
    extraAllowedViews: [],
    piiAccessRoles: rolesWhere(demoRoles, (r) => r.allowPii),
    piiTransformRoles: [],
    aggregateOnlyRoles: [],
    aggregates: null,
    audit: DEFAULT_AUDIT_POLICY,
    injectionScan: { mode: "flag", boundaryMarkers: true },
    tenantBypassRoles: [],
    rateLimits: tiersByRole(demoRoles, (r) => r.rateLimit),
    validationRateLimits: tiersByRole(demoRoles, (r) => r.validationRateLimit),
    rateLimiting: { store: "memory", keyPrefix: "mcpsdb:v1:", commandTimeoutSeconds: 1 },
    pii: {
      explicitColumnsByTable,
      autoTagPatternSources: [],
      autoTagPatterns: [],
      extraSensitiveSubstrings: [],
      transforms: {},
    },
    templates: [],
    seedTableMetadata: { ...seedMeta },
  };
}

/**
 * Classifies live-introspected database tables using policy default-deny table lists,
 * explicit per-table PII declarations, and compiled PII regex auto-taggers.
 */
export function classifyTableMetadataWithPolicy(
  introspectedTables: readonly IntrospectedTable[],
  policy: ResolvedPolicy
): {
  tableMetadata: Record<string, TableMetadata>;
  piiColumnsByTable: Record<string, Set<string>>;
  allPiiColumns: Set<string>;
  ambiguousTables: Set<string>;
} {
  const nonAdminTables = new Set<string>();
  const allConfiguredTables = new Set<string>();
  for (const [roleKey, tables] of Object.entries(policy.roleAllowedTables)) {
    if (roleKey === "unauthenticated") continue;
    for (const tbl of tables) {
      allConfiguredTables.add(tbl);
      if (roleKey !== "admin") {
        nonAdminTables.add(tbl);
      }
    }
  }

  // Count how many schemas define each unqualified table name in the database.
  const schemaCountByUnqualified = new Map<string, Set<string>>();
  for (const rawTable of introspectedTables) {
    const parsed = parseObjectName(rawTable.name);
    const schema = rawTable.schema?.toLowerCase() ?? parsed.schema;
    if (!schema) continue;
    let schemas = schemaCountByUnqualified.get(parsed.table);
    if (!schemas) {
      schemas = new Set<string>();
      schemaCountByUnqualified.set(parsed.table, schemas);
    }
    schemas.add(schema);
  }
  const ambiguousTables = new Set<string>();
  for (const [tbl, schemas] of schemaCountByUnqualified.entries()) {
    if (schemas.size > 1) ambiguousTables.add(tbl);
  }

  const defaultSchema = policy.engine.allowedSchemas[0]?.toLowerCase() ?? "public";
  const tableMetadata: Record<string, TableMetadata> = {};
  const piiColumnsByTable: Record<string, Set<string>> = {};
  const allPiiColumns = new Set<string>();

  for (const rawTable of introspectedTables) {
    const parsed = parseObjectName(rawTable.name);
    const schema = (rawTable.schema ?? parsed.schema)?.toLowerCase();
    const unqualified = parsed.table;
    const qualified = schema ? `${schema}.${unqualified}` : unqualified;

    // Resolve the canonical catalog key matching policy declarations.
    // Prefer explicit `schema.table` if configured; fall back to unqualified
    // only when that table name is unambiguous across allowed schemas.
    let canonicalKey: string | null = null;
    if (allConfiguredTables.size === 0) {
      canonicalKey = ambiguousTables.has(unqualified) ? qualified : unqualified;
    } else if (allConfiguredTables.has(qualified)) {
      canonicalKey = qualified;
    } else if (
      allConfiguredTables.has(unqualified) &&
      !ambiguousTables.has(unqualified) &&
      (!schema || schema === defaultSchema || (schemaCountByUnqualified.get(unqualified)?.size ?? 0) === 1)
    ) {
      canonicalKey = unqualified;
    }

    if (!canonicalKey) {
      continue;
    }

    const explicitForTable =
      policy.pii.explicitColumnsByTable[canonicalKey] ??
      (canonicalKey !== unqualified ? policy.pii.explicitColumnsByTable[unqualified] : undefined) ??
      new Set<string>();
    const tablePiiSet = new Set<string>(explicitForTable);
    const seedTable =
      policy.seedTableMetadata[canonicalKey] ??
      (canonicalKey !== unqualified ? policy.seedTableMetadata[unqualified] : undefined);
    const seedColsByName = new Map(
      (seedTable?.columns ?? []).map((c) => [c.name.toLowerCase(), c])
    );

    const columns: ColumnMetadata[] = rawTable.columns.map((col) => {
      const lowerCol = col.name.toLowerCase();
      const seedCol = seedColsByName.get(lowerCol);
      const matchedAutoPattern = policy.pii.autoTagPatterns.some((re) =>
        re.test(lowerCol)
      );
      const isPII =
        explicitForTable.has(lowerCol) ||
        matchedAutoPattern ||
        Boolean(seedCol?.isPII);

      if (isPII) {
        tablePiiSet.add(lowerCol);
        allPiiColumns.add(lowerCol);
      }

      return {
        name: col.name,
        type: col.type || seedCol?.type || "TEXT",
        isPII,
        description:
          seedCol?.description ??
          (isPII
            ? `Restricted PII column (${col.type || "TEXT"})`
            : `Introspected column (${col.type || "TEXT"})`),
      };
    });

    if (tablePiiSet.size > 0) {
      piiColumnsByTable[canonicalKey] = tablePiiSet;
    }

    tableMetadata[canonicalKey] = {
      name: canonicalKey,
      description:
        rawTable.description ??
        seedTable?.description ??
        `Authorized ${policy.engine.type} relation '${canonicalKey}'`,
      adminOnly: !nonAdminTables.has(canonicalKey),
      rowCount: rawTable.rowCount,
      columns,
    };
  }

  return {
    tableMetadata,
    piiColumnsByTable,
    allPiiColumns,
    ambiguousTables,
  };
}
