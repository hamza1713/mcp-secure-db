import fs from "node:fs";
import path from "node:path";
import YAML from "yaml";
import { BuiltinRole, ColumnMetadata, TableMetadata, UserRole } from "../types.js";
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
}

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
  adhocSql: {
    enabled: boolean;
    allowedRoles: string[];
    defaultLimit: number;
    maxRows: number;
    maxOffset: number;
  };
  /** Every authenticated role: the built-ins plus custom roles from the policy. */
  roles: Record<string, ResolvedRolePolicy>;
  roleAllowedTables: Record<UserRole, readonly string[]>;
  /**
   * Every configured view name. Used only to recognise views (catalog membership,
   * CTE shadowing, wildcard checks); it never grants read access.
   */
  extraAllowedViews: string[];
  /** Roles with `allow_pii: true`. */
  piiAccessRoles: string[];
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

  const roleAllowedTables: Record<string, readonly string[]> = { unauthenticated: [] };
  for (const [name, role] of Object.entries(roles)) {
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
    adhocSql: {
      enabled: doc.adhoc_sql.enabled,
      allowedRoles: [...doc.adhoc_sql.allowed_roles],
      defaultLimit: doc.adhoc_sql.default_limit,
      maxRows: doc.adhoc_sql.max_rows,
      maxOffset: doc.adhoc_sql.max_offset,
    },
    roles,
    roleAllowedTables,
    extraAllowedViews,
    piiAccessRoles: rolesWhere(roles, (r) => r.allowPii),
    tenantBypassRoles: rolesWhere(roles, (r) => r.bypassTenantRequirement),
    rateLimits: tiersByRole(roles, (role) => role.rateLimit),
    validationRateLimits: tiersByRole(roles, (role) => role.validationRateLimit),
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
    adhocSql: {
      enabled: true,
      allowedRoles: ["analyst", "admin"],
      defaultLimit: SQL_LIMITS.defaultLimit,
      maxRows: SQL_LIMITS.maxRows,
      maxOffset: SQL_LIMITS.maxOffset,
    },
    roles: demoRoles,
    roleAllowedTables: {
      unauthenticated: [],
      public_viewer: [...roleTableMap.public_viewer],
      analyst: [...roleTableMap.analyst],
      admin: [...roleTableMap.admin],
    },
    extraAllowedViews: [],
    piiAccessRoles: rolesWhere(demoRoles, (r) => r.allowPii),
    tenantBypassRoles: [],
    rateLimits: tiersByRole(demoRoles, (r) => r.rateLimit),
    validationRateLimits: tiersByRole(demoRoles, (r) => r.validationRateLimit),
    rateLimiting: { store: "memory", keyPrefix: "mcpsdb:v1:", commandTimeoutSeconds: 1 },
    pii: {
      explicitColumnsByTable,
      autoTagPatternSources: [],
      autoTagPatterns: [],
      extraSensitiveSubstrings: [],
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
} {
  const nonAdminTables = new Set<string>([
    ...policy.roleAllowedTables.public_viewer,
    ...policy.roleAllowedTables.analyst,
  ]);
  const allConfiguredTables = new Set<string>([
    ...nonAdminTables,
    ...policy.roleAllowedTables.admin,
  ]);

  const tableMetadata: Record<string, TableMetadata> = {};
  const piiColumnsByTable: Record<string, Set<string>> = {};
  const allPiiColumns = new Set<string>();

  for (const rawTable of introspectedTables) {
    const lowerTable = rawTable.name.toLowerCase();
    // Strict default-deny: ignore any table not explicitly granted to at least one role
    if (allConfiguredTables.size > 0 && !allConfiguredTables.has(lowerTable)) {
      continue;
    }

    const explicitForTable =
      policy.pii.explicitColumnsByTable[lowerTable] ?? new Set<string>();
    const tablePiiSet = new Set<string>(explicitForTable);
    const seedTable = policy.seedTableMetadata[lowerTable];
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
      piiColumnsByTable[lowerTable] = tablePiiSet;
    }

    tableMetadata[lowerTable] = {
      name: lowerTable,
      description:
        rawTable.description ??
        seedTable?.description ??
        `Authorized ${policy.engine.type} relation '${lowerTable}'`,
      adminOnly: !nonAdminTables.has(lowerTable),
      rowCount: rawTable.rowCount,
      columns,
    };
  }

  return {
    tableMetadata,
    piiColumnsByTable,
    allPiiColumns,
  };
}
