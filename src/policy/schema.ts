import { z } from "zod";

export const BUILTIN_TOOL_NAMES = new Set([
  "whoami",
  "list_tables",
  "describe_table",
  "verify_query_safety",
  "execute_analytical_sql",
  "get_security_audit_log",
]);

export const PII_TRANSFORM_KINDS = ["email", "last4", "redact", "tokenize"] as const;
export type PiiTransformKind = (typeof PII_TRANSFORM_KINDS)[number];

export const DEFAULT_PII_AUTO_TAG_PATTERNS: readonly string[] = [
  "(?:^|_)(?:email|e_mail|ssn|social_security|password|passwd|pwd|secret|token|api_key|private_key|salary|compensation|dob|date_of_birth|credit_card|card_number|iban|client_ip|ip_address|stripe_customer_id)(?:$|_)",
];

const SAFE_IDENTIFIER_REGEX = /^[a-zA-Z_][a-zA-Z0-9_]*$/;
const SAFE_OBJECT_IDENTIFIER_REGEX =
  /^[a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)?$/;
const SAFE_TOOL_NAME_REGEX = /^[a-z][a-z0-9_]{1,63}$/;
const NESTED_QUANTIFIER_REGEX = /\([^)]*[+*][^)]*\)[+*?]/;

/** Built-in roles that exist in every policy (with empty grants unless configured). */
export const BUILTIN_ROLE_NAMES = ["public_viewer", "analyst", "admin"] as const;
/** Names no policy role may use. */
export const RESERVED_ROLE_NAMES = new Set(["unauthenticated", "system"]);
export const MAX_POLICY_ROLES = 32;
/** Role names: lowercase, start with a letter, 2-32 characters. */
export const ROLE_NAME_REGEX = /^[a-z][a-z0-9_]{1,31}$/;

const RoleNameSchema = z
  .string()
  .regex(ROLE_NAME_REGEX, "Role names must match ^[a-z][a-z0-9_]{1,31}$")
  .refine((n) => !RESERVED_ROLE_NAMES.has(n), "Role name is reserved");

// Role references in templates / adhoc_sql; checked against declared roles below.
const AuthenticatedRoleSchema = RoleNameSchema;

export const RateLimitPolicySchema = z
  .object({
    max_queries_per_minute: z.number().int().min(0).max(10000),
    max_rows_per_hour: z.number().int().min(0).max(10_000_000),
  })
  .strict();

export const RolePolicySchema = z
  .object({
    tables: z
      .array(
        z.string().regex(SAFE_OBJECT_IDENTIFIER_REGEX, "Invalid table identifier (use table or schema.table)")
      )
      .default([]),
    views: z
      .array(
        z.string().regex(SAFE_OBJECT_IDENTIFIER_REGEX, "Invalid view identifier (use view or schema.view)")
      )
      .default([]),
    pg_role: z
      .string()
      .regex(SAFE_IDENTIFIER_REGEX, "Invalid PostgreSQL role identifier")
      .optional(),
    allow_pii: z.boolean().optional(),
    /** May read the security audit log (tool and /metrics). Default: admin only. */
    can_read_audit: z.boolean().optional(),
    /**
     * Precedence when one identity maps to several roles (highest wins).
     * Defaults: public_viewer 10, analyst 20, admin 30, custom roles 15.
     */
    rank: z.number().int().min(1).max(1000).optional(),
    /**
     * Allow this role to query without a verified tenant when
     * tenant_isolation.require_tenant_id is on. Off for every role by default.
     */
    bypass_tenant_requirement: z.boolean().optional(),
    rate_limit: RateLimitPolicySchema.optional(),
    /** Budget for verify_query_safety dry runs. */
    validation_rate_limit: RateLimitPolicySchema.optional(),
    /**
     * PII without allow_pii: "block" (default) rejects PII columns; "transform"
     * returns columns listed under pii.transforms masked or tokenized instead.
     */
    pii_mode: z.enum(["block", "transform"]).optional(),
    /**
     * Read aggregates.tables only through aggregate queries whose groups each
     * cover at least aggregates.min_group_size distinct entities. Default false.
     */
    aggregate_only: z.boolean().optional(),
    /** May approve other people's queries (second_person approvals). Default false. */
    can_approve: z.boolean().optional(),
    /** May switch on break-glass for their own direct queries. Default false. */
    can_break_glass: z.boolean().optional(),
  })
  .strict();

export const APPROVAL_LEVELS = ["confirm", "user_step_up", "second_person"] as const;
export type ApprovalLevel = (typeof APPROVAL_LEVELS)[number];
const WEEKDAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"] as const;
const CLOCK_REGEX = /^([01]\d|2[0-3]):[0-5]\d$/;

export const ApprovalRuleSchema = z
  .object({
    name: z.string().regex(/^[a-z][a-z0-9_]{1,63}$/, "Rule names must be lowercase snake_case"),
    level: z.enum(APPROVAL_LEVELS),
    /** Every condition given must hold; a rule with no conditions matches every query. */
    when: z
      .object({
        /** The query reads any of these tables or views. */
        tables: z
          .array(
            z
              .string()
              .regex(
                SAFE_OBJECT_IDENTIFIER_REGEX,
                "Invalid table identifier (use table or schema.table)"
              )
          )
          .min(1)
          .optional(),
        /** The caller is one of these agents ("*" = any agent). */
        agents: z.array(z.string().min(1).max(64)).min(1).optional(),
        /** The caller's base role is one of these. */
        roles: z.array(RoleNameSchema).min(1).optional(),
        /** The query may return more rows than this (its effective LIMIT). */
        row_limit_above: z.number().int().min(0).optional(),
        /** The query reads raw PII columns. */
        pii: z.boolean().optional(),
        /** Outside this weekly window (local time in `timezone`). */
        outside_hours: z
          .object({
            start: z.string().regex(CLOCK_REGEX, "Use HH:MM"),
            end: z.string().regex(CLOCK_REGEX, "Use HH:MM"),
            timezone: z.string().min(1).max(64).default("UTC"),
            days: z.array(z.enum(WEEKDAYS)).min(1).default(["mon", "tue", "wed", "thu", "fri"]),
          })
          .strict()
          .optional(),
      })
      .strict()
      .default({}),
  })
  .strict();

export const ApprovalsPolicySchema = z
  .object({
    rules: z.array(ApprovalRuleSchema).max(50).default([]),
    /** How long a request waits for a decision, and an approval stays usable. */
    ttl_seconds: z.number().int().min(30).max(86400).default(900),
    /** OAuth clients approvers must use (their own app, never an agent). Empty: any direct client. */
    approver_clients: z.array(z.string().min(1).max(64)).max(32).default([]),
    /** An OAuth approver must have signed in within this many seconds (token auth_time). */
    max_auth_age_seconds: z.number().int().min(30).max(86400).default(600),
    /** Retained only for compatibility with explicit false. */
    allow_non_oauth_approvers: z.literal(false).default(false),
    /** Emit PENDING_APPROVAL notifications to MCP_SECURE_DB_ALERT_WEBHOOK_URL. Default true. */
    notify_on_pending: z.boolean().default(true),
    /** External base URL used for signed approval links in notifications (e.g. https://gateway.example.com). */
    public_base_url: z.string().url().optional(),
    /** Lifetime in seconds for HMAC-signed approval deep-links. Default 900. */
    magic_link_ttl_seconds: z.number().int().min(60).max(3600).default(900),
  })
  .strict();

export const BreakGlassPolicySchema = z
  .object({
    enabled: z.boolean().default(false),
    max_ttl_seconds: z.number().int().min(60).max(86400).default(3600),
    min_reason_length: z.number().int().min(1).max(500).default(15),
  })
  .strict();

/**
 * Agent ids are OAuth client ids. They become part of internal grant keys
 * (`role~agent`), so `~` and anything outside this set is rejected.
 */
export const AGENT_ID_REGEX = /^[A-Za-z0-9][A-Za-z0-9._:@-]{0,63}$/;
export const MAX_POLICY_AGENTS = 64;
export const AGENT_CLAIM_SOURCES = ["act", "azp", "client_id"] as const;

const AgentIdSchema = z
  .string()
  .regex(AGENT_ID_REGEX, "Agent ids must match ^[A-Za-z0-9][A-Za-z0-9._:@-]{0,63}$");

export const AgentPolicySchema = z
  .object({
    /** User roles this agent may act for. Absent: every role. */
    roles: z.array(RoleNameSchema).min(1).optional(),
    /** Ceiling: the agent never gets more than this role's grants. */
    max_role: RoleNameSchema.optional(),
    /** Ceiling on tables and views, intersected with the user's role. */
    tables: z
      .array(
        z
          .string()
          .regex(
            SAFE_OBJECT_IDENTIFIER_REGEX,
            "Invalid table identifier (use table or schema.table)"
          )
      )
      .optional(),
    /** Tools the agent may call (intersected with the user's role). Absent: all. */
    tools: z.array(z.string().regex(SAFE_TOOL_NAME_REGEX, "Invalid tool name")).optional(),
    /** Raw PII only if both the user's role and this flag allow it. Default false. */
    allow_pii: z.boolean().default(false),
    /** Masked/tokenized PII only if both the user's role and this setting allow it. Default block. */
    pii_mode: z.enum(["block", "transform"]).default("block"),
    /** Aggregate-only access to aggregates.tables, whatever the user's role allows. Default false. */
    aggregate_only: z.boolean().default(false),
    /** Audit-log access only if both the user's role and this flag allow it. Default false. */
    can_read_audit: z.boolean().default(false),
    /** Tenant bypass only if both the user's role and this flag allow it. Default false. */
    bypass_tenant_requirement: z.boolean().default(false),
    /** Budget per (user, agent); the user's own budget still applies. */
    rate_limit: RateLimitPolicySchema.optional(),
    validation_rate_limit: RateLimitPolicySchema.optional(),
    /** Accept tokens with no human user behind them (client credentials). Default false. */
    allow_standalone: z.boolean().default(false),
    /** Role to use for standalone tokens (required when allow_standalone is true). */
    standalone_role: RoleNameSchema.optional(),
    /** Explicit PostgreSQL role per user role, so the database enforces the agent ceiling too. */
    pg_role_for: z
      .record(
        RoleNameSchema,
        z.string().regex(SAFE_IDENTIFIER_REGEX, "Invalid PostgreSQL role identifier")
      )
      .optional(),
  })
  .strict();

export const AgentIdentityPolicySchema = z
  .object({
    /** Where to read the agent from, first match wins. */
    claim_order: z
      .array(z.enum(AGENT_CLAIM_SOURCES))
      .min(1)
      .default(["act", "azp", "client_id"]),
    /** What to do with an agent not listed under `agents`. */
    unknown: z.enum(["deny", "as_user"]).optional(),
    /** Longest accepted delegation chain (nested `act` claims). */
    max_act_depth: z.number().int().min(1).max(8).default(4),
    /** OAuth clients that are the user's own app, not an agent (e.g. a web console). */
    direct_clients: z.array(AgentIdSchema).max(64).default([]),
  })
  .strict();

export const AggregatesPolicySchema = z
  .object({
    /** Smallest number of distinct entities a returned group may describe. */
    min_group_size: z.number().int().min(2).max(10000).default(10),
    /** Allow MIN()/MAX() on protected tables for aggregate_only roles. Default false (prevents extreme-value leakage). */
    allow_min_max: z.boolean().default(false),
    /** Post-query privacy noise mode applied to aggregate counts/summaries. */
    noise_mode: z.enum(["none", "rounding", "laplace"]).default("none"),
    /** Count rounding bucket size when noise_mode is "rounding". */
    count_rounding_step: z.number().int().min(2).max(1000).default(5),
    /** Differential privacy epsilon when noise_mode is "laplace". */
    epsilon: z.number().min(0.05).max(10).default(1.0),
    /** Optional max aggregate queries per (principal, protected table) per hour. */
    privacy_budget_per_hour: z.number().int().min(1).max(10000).optional(),
    /** Tables that describe people or other entities, and the column naming the entity. */
    tables: z
      .record(
        z
          .string()
          .regex(
            SAFE_OBJECT_IDENTIFIER_REGEX,
            "Invalid table identifier (use table or schema.table)"
          ),
        z
          .object({
            entity_key: z.string().regex(SAFE_IDENTIFIER_REGEX, "Invalid column identifier"),
            allowed_filter_columns: z
              .array(z.string().regex(SAFE_IDENTIFIER_REGEX, "Invalid column identifier"))
              .optional(),
          })
          .strict()
      )
      .default({}),
  })
  .strict();

export const AuditSinkSchema = z.discriminatedUnion("type", [
  z
    .object({
      type: z.literal("postgres"),
      schema: z.string().regex(SAFE_IDENTIFIER_REGEX, "Invalid PostgreSQL schema").default("mcp_audit"),
      table: z.string().regex(SAFE_IDENTIFIER_REGEX, "Invalid PostgreSQL table").default("audit_log"),
      batch_size: z.number().int().min(1).max(500).default(50),
      flush_interval_ms: z.number().int().min(50).max(10000).default(250),
      max_queue_size: z.number().int().min(100).max(100000).default(4096),
    })
    .strict(),
  z
    .object({
      type: z.literal("webhook"),
      url_env: z
        .string()
        .regex(/^[A-Z_][A-Z0-9_]*$/, "Must be an uppercase env var name")
        .default("MCP_SECURE_DB_AUDIT_WEBHOOK_URL"),
      hmac_secret_env: z
        .string()
        .regex(/^[A-Z_][A-Z0-9_]*$/, "Must be an uppercase env var name")
        .default("MCP_SECURE_DB_AUDIT_WEBHOOK_SECRET"),
      batch_size: z.number().int().min(1).max(500).default(50),
      flush_interval_ms: z.number().int().min(50).max(10000).default(500),
      max_queue_size: z.number().int().min(100).max(100000).default(4096),
      timeout_ms: z.number().int().min(500).max(30000).default(3000),
    })
    .strict(),
]);

export const AuditPolicySchema = z
  .object({
    local_jsonl: z
      .object({
        enabled: z.boolean().default(true),
        path: z.string().min(1).optional(),
      })
      .strict()
      .default({ enabled: true }),
    sinks: z.array(AuditSinkSchema).max(8).default([]),
    /** Require every remote sink to confirm the release intent before returning query results. */
    fail_closed: z.boolean().default(false),
  })
  .strict();

export const InjectionScanPolicySchema = z
  .object({
    /**
     * What to do when returned data looks like a prompt injection:
     * flag (default: return it, annotated), redact (replace the cell),
     * block (refuse the whole result), off.
     */
    mode: z.enum(["off", "flag", "redact", "block"]).default("flag"),
    /** Wrap rows in per-response random markers. Default true. */
    boundary_markers: z.boolean().default(true),
  })
  .strict();

export const TemplateParameterSchema = z
  .object({
    type: z.enum(["string", "integer", "number", "boolean"]),
    description: z.string().max(300).optional(),
    required: z.boolean().default(true),
    default: z.union([z.string(), z.number(), z.boolean()]).optional(),
    enum: z.array(z.string()).min(1).max(100).optional(),
    min: z.number().optional(),
    max: z.number().optional(),
    max_length: z.number().int().positive().max(4096).optional(),
  })
  .strict();

export const TemplateDefinitionSchema = z
  .object({
    name: z
      .string()
      .regex(
        SAFE_TOOL_NAME_REGEX,
        "Template tool name must be lowercase snake_case (2-64 chars)"
      )
      .refine(
        (name) => !BUILTIN_TOOL_NAMES.has(name),
        "Template name collides with a built-in MCP tool"
      ),
    description: z.string().min(4).max(500),
    allowed_roles: z.array(AuthenticatedRoleSchema).min(1),
    sql: z.string().min(6).max(4096),
    parameters: z
      .record(
        z
          .string()
          .regex(SAFE_IDENTIFIER_REGEX, "Invalid parameter name")
          .refine(
            (name) => name.toLowerCase() !== "ctx" && !name.toLowerCase().startsWith("ctx_"),
            "Parameter name cannot shadow reserved server context prefix 'ctx'"
          ),
        TemplateParameterSchema
      )
      .default({}),
  })
  .strict();

const SafeRegexStringSchema = z
  .string()
  .min(1)
  .max(256, "PII auto-tag regex pattern must be at most 256 characters")
  .refine(
    (pat) => !NESTED_QUANTIFIER_REGEX.test(pat),
    "PII auto-tag regex pattern cannot contain nested quantifiers"
  )
  .refine((pat) => {
    try {
      new RegExp(pat, "i");
      return true;
    } catch {
      return false;
    }
  }, "Invalid regular expression syntax in pii.auto_tag_patterns");

export const EnginePolicySchema = z
  .object({
    type: z.enum(["sqlite", "postgres"]).default("sqlite"),
    sqlite_path: z.string().min(1).optional(),
    connection_string_env: z
      .string()
      .regex(/^[A-Z_][A-Z0-9_]*$/, "Must be an uppercase environment variable name")
      .default("DATABASE_URL"),
    allowed_schemas: z
      .array(
        z
          .string()
          .regex(SAFE_IDENTIFIER_REGEX, "Invalid PostgreSQL schema identifier")
      )
      .min(1)
      .default(["public"]),
    statement_timeout_ms: z.number().int().min(100).max(60000).default(5000),
    max_connections: z.number().int().min(1).max(100).default(10),
    worker_pool_size: z.number().int().min(1).max(8).default(1),
    ssl: z
      .union([
        z.boolean(),
        z.object({ rejectUnauthorized: z.boolean().optional() }).strict(),
      ])
      .optional(),
  })
  .strict();

export const TenantIsolationPolicySchema = z
  .object({
    enabled: z.boolean().default(false),
    require_tenant_id: z.boolean().default(false),
    pg_tenant_setting: z
      .string()
      .regex(
        /^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$/,
        "Must be a PostgreSQL custom GUC name (e.g. app.tenant_id)"
      )
      .default("app.tenant_id"),
    pg_principal_setting: z
      .string()
      .regex(
        /^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$/,
        "Must be a PostgreSQL custom GUC name (e.g. app.principal)"
      )
      .default("app.principal"),
  })
  .strict();

export const RateLimitingPolicySchema = z
  .object({
    /**
     * "memory" keeps limits per process; "redis" shares them across replicas
     * (URL from MCP_SECURE_DB_REDIS_URL). If Redis is unreachable, calls are denied.
     */
    store: z.enum(["memory", "redis"]).default("memory"),
    key_prefix: z
      .string()
      .regex(/^[a-zA-Z0-9:_-]{1,64}$/, "Invalid Redis key prefix")
      .default("mcpsdb:v1:"),
    command_timeout_seconds: z.number().min(0.05).max(30).default(1),
  })
  .strict();

export const AdhocSqlPolicySchema = z
  .object({
    enabled: z.boolean().default(true),
    allowed_roles: z
      .array(AuthenticatedRoleSchema)
      .default(["analyst", "admin"]),
    default_limit: z.number().int().min(1).max(1000).default(100),
    max_rows: z.number().int().min(1).max(5000).default(1000),
    max_offset: z.number().int().min(0).max(100000).default(10000),
  })
  .strict();

export const PiiPolicySchema = z
  .object({
    columns: z
      .record(
        z
          .string()
          .regex(
            SAFE_OBJECT_IDENTIFIER_REGEX,
            "Invalid table name in pii.columns (use table or schema.table)"
          ),
        z.array(
          z.string().regex(SAFE_IDENTIFIER_REGEX, "Invalid column name in pii.columns")
        )
      )
      .default({}),
    auto_tag_patterns: z
      .array(SafeRegexStringSchema)
      .max(20)
      .default([...DEFAULT_PII_AUTO_TAG_PATTERNS]),
    extra_sensitive_substrings: z.array(z.string().min(6).max(128)).max(100).default([]),
    /**
     * Opt-in masking per column ("table.column" or "schema.table.column"):
     * email (a***@domain), last4 (****1234), redact ([REDACTED]) or tokenize.
     * Applies only to roles/agents with pii_mode: transform.
     */
    transforms: z
      .record(
        z
          .string()
          .regex(
            /^[a-zA-Z_][a-zA-Z0-9_]*\.[a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)?$/,
            "Use table.column or schema.table.column"
          ),
        z.enum(PII_TRANSFORM_KINDS)
      )
      .default({}),
  })
  .strict();

export const PolicyFileSchema = z
  .object({
    version: z.literal(1),
    engine: EnginePolicySchema.default({
      type: "sqlite",
      connection_string_env: "DATABASE_URL",
      allowed_schemas: ["public"],
      statement_timeout_ms: 5000,
      max_connections: 10,
      worker_pool_size: 1,
    }),
    tenant_isolation: TenantIsolationPolicySchema.default({
      enabled: false,
      require_tenant_id: false,
      pg_tenant_setting: "app.tenant_id",
      pg_principal_setting: "app.principal",
    }),
    work: z.object({
      max_active: z.number().int().min(1).max(512).default(32),
      per_principal: z.number().int().min(1).max(512).default(8),
      deadline_ms: z.number().int().min(100).max(120000).default(30000),
    }).strict().default({ max_active: 32, per_principal: 8, deadline_ms: 30000 }),
    results: z.object({ max_bytes: z.number().int().positive().max(64 * 1024 * 1024) })
      .strict().default({ max_bytes: 1024 * 1024 }),
    adhoc_sql: AdhocSqlPolicySchema.default({
      enabled: true,
      allowed_roles: ["analyst", "admin"],
      default_limit: 100,
      max_rows: 1000,
      max_offset: 10000,
    }),
    // Built-in roles (public_viewer, analyst, admin) always exist; any other key
    // declares a custom role.
    roles: z
      .record(RoleNameSchema, RolePolicySchema)
      .refine(
        (r) => Object.keys(r).length <= MAX_POLICY_ROLES,
        `At most ${MAX_POLICY_ROLES} roles may be declared`
      ),
    rate_limiting: RateLimitingPolicySchema.default({
      store: "memory",
      key_prefix: "mcpsdb:v1:",
      command_timeout_seconds: 1,
    }),
    pii: PiiPolicySchema.default({
      columns: {},
      auto_tag_patterns: [...DEFAULT_PII_AUTO_TAG_PATTERNS],
      extra_sensitive_substrings: [],
      transforms: {},
    }),
    templates: z.array(TemplateDefinitionSchema).max(100).default([]),
    agent_identity: AgentIdentityPolicySchema.optional(),
    approvals: ApprovalsPolicySchema.optional(),
    aggregates: AggregatesPolicySchema.optional(),
    audit: AuditPolicySchema.optional(),
    injection_scan: InjectionScanPolicySchema.optional(),
    break_glass: BreakGlassPolicySchema.optional(),
    agents: z
      .record(AgentIdSchema, AgentPolicySchema)
      .refine(
        (a) => Object.keys(a).length <= MAX_POLICY_AGENTS,
        `At most ${MAX_POLICY_AGENTS} agents may be declared`
      )
      .default({}),
  })
  .strict()
  .superRefine((doc, ctx) => {
    const names = new Set<string>();
    for (let i = 0; i < doc.templates.length; i++) {
      const t = doc.templates[i];
      if (names.has(t.name)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["templates", i, "name"],
          message: `Duplicate template name '${t.name}'`,
        });
      }
      names.add(t.name);
    }
    const declared = new Set<string>([
      ...BUILTIN_ROLE_NAMES,
      ...Object.keys(doc.roles),
    ]);
    doc.adhoc_sql.allowed_roles.forEach((r, i) => {
      if (!declared.has(r)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["adhoc_sql", "allowed_roles", i],
          message: `Unknown role '${r}' (declare it under roles)`,
        });
      }
    });
    doc.templates.forEach((t, ti) => {
      t.allowed_roles.forEach((r, i) => {
        if (!declared.has(r)) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ["templates", ti, "allowed_roles", i],
            message: `Unknown role '${r}' (declare it under roles)`,
          });
        }
      });
    });
    for (const [agentId, agent] of Object.entries(doc.agents)) {
      const refs: Array<[string, string, Array<string | number>]> = [];
      agent.roles?.forEach((r, i) => refs.push([r, "roles", ["agents", agentId, "roles", i]]));
      if (agent.max_role) refs.push([agent.max_role, "max_role", ["agents", agentId, "max_role"]]);
      if (agent.standalone_role) {
        refs.push([agent.standalone_role, "standalone_role", ["agents", agentId, "standalone_role"]]);
      }
      for (const r of Object.keys(agent.pg_role_for ?? {})) {
        refs.push([r, "pg_role_for", ["agents", agentId, "pg_role_for", r]]);
      }
      for (const [role, , path] of refs) {
        if (!declared.has(role)) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path,
            message: `Unknown role '${role}' (declare it under roles)`,
          });
        }
      }
      if (agent.allow_standalone && !agent.standalone_role) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["agents", agentId, "standalone_role"],
          message: "allow_standalone needs standalone_role",
        });
      }
      if (doc.agent_identity?.direct_clients.includes(agentId)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["agents", agentId],
          message: `'${agentId}' is listed both as an agent and as a direct client`,
        });
      }
    }
    const ruleNames = new Set<string>();
    doc.approvals?.rules.forEach((rule, i) => {
      if (ruleNames.has(rule.name)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["approvals", "rules", i, "name"],
          message: `Duplicate approval rule '${rule.name}'`,
        });
      }
      ruleNames.add(rule.name);
      rule.when.roles?.forEach((r, j) => {
        if (!declared.has(r)) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ["approvals", "rules", i, "when", "roles", j],
            message: `Unknown role '${r}' (declare it under roles)`,
          });
        }
      });
      const tz = rule.when.outside_hours?.timezone;
      if (tz) {
        try {
          new Intl.DateTimeFormat("en-US", { timeZone: tz });
        } catch {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ["approvals", "rules", i, "when", "outside_hours", "timezone"],
            message: `Unknown time zone '${tz}'`,
          });
        }
      }
    });
    if (doc.engine.type === "postgres") {
      for (const [name, role] of Object.entries(doc.roles)) {
        if (!(BUILTIN_ROLE_NAMES as readonly string[]).includes(name) && !role.pg_role) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ["roles", name, "pg_role"],
            message: `Custom role '${name}' needs pg_role on the postgres engine`,
          });
        }
      }
    }
    if (doc.adhoc_sql.default_limit > doc.adhoc_sql.max_rows) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["adhoc_sql", "default_limit"],
        message: "adhoc_sql.default_limit cannot exceed adhoc_sql.max_rows",
      });
    }
  });

export type PolicyFile = z.infer<typeof PolicyFileSchema>;
export type TemplateParameterPolicy = z.infer<typeof TemplateParameterSchema>;
export type TemplatePolicy = z.infer<typeof TemplateDefinitionSchema>;
