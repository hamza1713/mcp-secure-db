import crypto from "node:crypto";
import { SecurityContext, UserRole } from "../types.js";
import { GRANT_KEY_SEPARATOR } from "./identity.js";

export type AuthenticatedRole = Exclude<UserRole, "unauthenticated">;

export const SAFE_TENANT_ID_REGEX = /^[a-zA-Z0-9._:@-]{1,128}$/;

export function validateTenantId(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (!trimmed || !SAFE_TENANT_ID_REGEX.test(trimmed)) return undefined;
  return trimmed;
}

export interface TokenRecord {
  principal: string;
  role: AuthenticatedRole;
  scopes: string[];
  tenantId?: string;
}

export const ROLE_TOOLS: Record<UserRole, string[]> = {
  unauthenticated: ["whoami"],
  public_viewer: [
    "whoami",
    "list_tables",
    "describe_table",
    "verify_query_safety",
  ],
  analyst: [
    "whoami",
    "list_tables",
    "describe_table",
    "verify_query_safety",
    "execute_analytical_sql",
  ],
  admin: [
    "whoami",
    "list_tables",
    "describe_table",
    "verify_query_safety",
    "execute_analytical_sql",
    "get_security_audit_log",
  ],
};

export const ROLE_RESOURCES: Record<UserRole, string[]> = {
  unauthenticated: [],
  public_viewer: ["schema://catalog", "policy://security-rules"],
  analyst: ["schema://catalog", "policy://security-rules"],
  admin: ["schema://catalog", "policy://security-rules"],
};

export const ROLE_PROMPTS: Record<UserRole, string[]> = {
  unauthenticated: [],
  public_viewer: [],
  analyst: ["executive_analytics"],
  admin: ["executive_analytics", "red_team_security_audit"],
};

/** Built-in role precedence when one identity maps to several roles. */
export const DEFAULT_ROLE_RANKS: Record<string, number> = {
  public_viewer: 10,
  analyst: 20,
  admin: 30,
};

/** Scope prefix that names a role directly (used for custom roles). */
export const ROLE_SCOPE_PREFIX = "db:role:";

const API_KEY_ROLE_REGEX = /^[a-z][a-z0-9_]{1,31}$/;

const DEFAULT_ROLE_SCOPES: Record<string, string[]> = {
  public_viewer: ["db:read:metadata"],
  analyst: ["db:read:metadata", "db:execute:analytics"],
  admin: [
    "db:read:metadata",
    "db:execute:analytics",
    "db:audit:read",
    "db:pii:access",
  ],
};

export const TOKEN_REGISTRY: Record<string, TokenRecord> = {
  "token-viewer-demo": {
    principal: "viewer@demo.internal",
    role: "public_viewer",
    scopes: [...DEFAULT_ROLE_SCOPES.public_viewer],
  },
  "token-analyst-demo": {
    principal: "analyst@demo.internal",
    role: "analyst",
    scopes: [...DEFAULT_ROLE_SCOPES.analyst],
  },
  "token-admin-demo": {
    principal: "secops-admin@demo.internal",
    role: "admin",
    scopes: [...DEFAULT_ROLE_SCOPES.admin],
  },
};

const DEMO_TOKEN_DIGESTS: Array<{ digest: Buffer; record: TokenRecord }> =
  Object.entries(TOKEN_REGISTRY).map(([token, record]) => ({
    digest: sha256Buffer(token),
    record,
  }));

function sha256Buffer(value: string): Buffer {
  return crypto.createHash("sha256").update(value, "utf8").digest();
}

/** Default scopes recorded for a role (built-in scope ladder, or db:role:<name>). */
export function defaultScopesForRole(role: string): string[] {
  return Object.hasOwn(DEFAULT_ROLE_SCOPES, role)
    ? [...DEFAULT_ROLE_SCOPES[role]]
    : [`${ROLE_SCOPE_PREFIX}${role}`];
}

/**
 * Syntactic check only: whether the active policy defines the role is decided
 * at resolution time, so a key for an undeclared role fails closed.
 */
function isWellFormedRoleName(role: unknown): role is AuthenticatedRole {
  return (
    typeof role === "string" &&
    role !== "unauthenticated" &&
    role !== "system" &&
    API_KEY_ROLE_REGEX.test(role)
  );
}

interface EnvApiKeyEntry {
  digest: Buffer;
  record: TokenRecord;
}

let cachedEnvApiKeysRaw: string | undefined = undefined;
let cachedEnvApiKeys: EnvApiKeyEntry[] = [];

function getEnvApiKeyEntries(): EnvApiKeyEntry[] {
  const raw = process.env.MCP_SECURE_DB_API_KEYS;
  if (raw === cachedEnvApiKeysRaw) {
    return cachedEnvApiKeys;
  }
  cachedEnvApiKeysRaw = raw;
  if (!raw || raw.trim().length === 0) {
    cachedEnvApiKeys = [];
    return cachedEnvApiKeys;
  }

  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      cachedEnvApiKeys = [];
      return cachedEnvApiKeys;
    }

    const entries: EnvApiKeyEntry[] = [];
    for (const item of parsed) {
      if (!item || typeof item !== "object") continue;
      const role = (item as Record<string, unknown>).role;
      const principal = (item as Record<string, unknown>).principal;
      const token = (item as Record<string, unknown>).token;
      const tokenSha256 = (item as Record<string, unknown>).tokenSha256;
      const scopesRaw = (item as Record<string, unknown>).scopes;

      if (!isWellFormedRoleName(role) || typeof principal !== "string" || !principal.trim()) {
        continue;
      }

      let digest: Buffer | null = null;
      if (typeof tokenSha256 === "string" && /^[0-9a-f]{64}$/i.test(tokenSha256.trim())) {
        digest = Buffer.from(tokenSha256.trim(), "hex");
      } else if (typeof token === "string" && token.trim().length > 0) {
        digest = sha256Buffer(token.trim());
      }
      if (!digest) continue;

      const scopes = Array.isArray(scopesRaw)
        ? scopesRaw.filter((s): s is string => typeof s === "string")
        : defaultScopesForRole(role);
      const tenantId = validateTenantId(
        (item as Record<string, unknown>).tenantId ??
          (item as Record<string, unknown>).tenant_id
      );

      entries.push({
        digest,
        record: {
          principal: principal.trim(),
          role,
          scopes,
          ...(tenantId ? { tenantId } : {}),
        },
      });
    }
    cachedEnvApiKeys = entries;
  } catch {
    cachedEnvApiKeys = [];
  }
  return cachedEnvApiKeys;
}

function matchDigestRecord(
  candidateDigest: Buffer,
  entries: ReadonlyArray<{ digest: Buffer; record: TokenRecord }>
): TokenRecord | null {
  let matched: TokenRecord | null = null;
  for (const entry of entries) {
    if (
      entry.digest.length === candidateDigest.length &&
      crypto.timingSafeEqual(entry.digest, candidateDigest)
    ) {
      matched = entry.record;
    }
  }
  return matched;
}

export interface OAuthLikeContext {
  clientId?: string;
  scopes?: string[];
  permissions?: string[];
  user?: { id?: string; email?: string; sub?: string } | Record<string, unknown>;
  payload?: Record<string, unknown>;
  extra?: Record<string, unknown>;
}

export interface ResolveContextOptions {
  allowInsecureDemo?: boolean;
  allowDemoTokens?: boolean;
  oauth?: OAuthLikeContext | null;
}

export function isInsecureDemoModeEnabled(override?: boolean): boolean {
  if (process.env.NODE_ENV === "production") {
    return false;
  }
  if (typeof override === "boolean") return override;
  return process.env.MCP_SECURE_DB_INSECURE_DEMO === "true";
}

export function isDemoTokensEnabled(override?: boolean): boolean {
  if (process.env.NODE_ENV === "production") {
    return false;
  }
  if (typeof override === "boolean") return override;
  return process.env.MCP_SECURE_DB_ALLOW_DEMO_TOKENS === "true";
}

export function isArgTokenEnabled(options?: { oauthEnabled?: boolean }): boolean {
  if (process.env.MCP_SECURE_DB_ALLOW_ARG_TOKEN === "true") return true;
  if (process.env.MCP_SECURE_DB_ALLOW_ARG_TOKEN === "false") return false;
  if (process.env.NODE_ENV === "production") return false;
  if (options?.oauthEnabled) return false;
  return true;
}

export interface RBACManagerOptions {
  /** Tools per role. Its keys define the set of known roles. */
  roleTools?: Record<string, string[]>;
  roleResources?: Record<string, string[]>;
  rolePrompts?: Record<string, string[]>;
  /** Precedence when one identity maps to several roles (highest wins). */
  roleRanks?: Record<string, number>;
}

function copyRoleMap(map: Record<string, string[]>): Record<string, string[]> {
  const out: Record<string, string[]> = Object.create(null);
  for (const [role, items] of Object.entries(map)) out[role] = [...items];
  if (!out.unauthenticated) out.unauthenticated = ["whoami"];
  return out;
}

export class RBACManager {
  private readonly roleTools: Record<string, string[]>;
  private readonly roleResources: Record<string, string[]>;
  private readonly rolePrompts: Record<string, string[]>;
  private readonly roleRanks: Record<string, number>;

  constructor(options: RBACManagerOptions = {}) {
    this.roleTools = copyRoleMap(options.roleTools ?? ROLE_TOOLS);
    this.roleResources = copyRoleMap(options.roleResources ?? ROLE_RESOURCES);
    this.rolePrompts = copyRoleMap(options.rolePrompts ?? ROLE_PROMPTS);
    this.roleResources.unauthenticated = [];
    this.rolePrompts.unauthenticated = [];
    this.roleRanks = { ...DEFAULT_ROLE_RANKS, ...(options.roleRanks ?? {}) };
  }

  /** True for an authenticated role the active policy defines. */
  public isKnownRole(role: string): boolean {
    // Grant keys (`role~agent`) are internal: no credential may name one as its role.
    return (
      role !== "unauthenticated" &&
      !role.includes(GRANT_KEY_SEPARATOR) &&
      Object.hasOwn(this.roleTools, role)
    );
  }

  /** Tools a role or grant key may call. */
  public toolsFor(roleOrGrantKey: string): string[] {
    return Object.hasOwn(this.roleTools, roleOrGrantKey)
      ? [...this.roleTools[roleOrGrantKey]]
      : [...this.roleTools.unauthenticated];
  }

  private rankOf(role: string): number {
    return Object.hasOwn(this.roleRanks, role) ? this.roleRanks[role] : 0;
  }

  private unknownRoleContext(principal: string, role: string, authSource: SecurityContext["authSource"]): SecurityContext {
    return {
      principal,
      role: "unauthenticated",
      authenticated: false,
      authSource,
      scopes: [],
      allowedTools: [...this.roleTools.unauthenticated],
      denialReason: `Role '${role}' is not defined in the active policy.`,
    };
  }

  /**
   * Resolves a trusted local stdio session role explicitly requested via CLI `--stdio-role`
   * (and optional `--stdio-tenant`). Never exposed over HTTP headers.
   */
  public resolveStdioRole(
    role: AuthenticatedRole,
    tenantId?: string
  ): SecurityContext {
    if (!this.isKnownRole(role)) {
      return this.unknownRoleContext(`stdio_local_${role}`, role, "stdio_local");
    }
    const validTenant = validateTenantId(tenantId);
    return {
      principal: `stdio_local_${role}`,
      role,
      authenticated: true,
      authSource: "stdio_local",
      scopes: defaultScopesForRole(role),
      allowedTools: [...this.roleTools[role]],
      ...(validTenant ? { tenantId: validTenant } : {}),
    };
  }
  /**
   * Resolves caller identity using default-deny semantics:
   * 1. Verified OAuth context (`ctx.auth` from `mcp-use` OAuth middleware), when present.
   * 2. Environment-configured API keys (`MCP_SECURE_DB_API_KEYS`) matched via constant-time SHA-256 comparison.
   * 3. Static local demo tokens ONLY when `NODE_ENV !== "production"` and `MCP_SECURE_DB_ALLOW_DEMO_TOKENS=true`.
   * 4. INSECURE demo fallback (`public_viewer`) ONLY when credentials are omitted, `NODE_ENV !== "production"`,
   *    and `MCP_SECURE_DB_INSECURE_DEMO=true` is explicitly set.
   * 5. Otherwise fails closed to `unauthenticated` (no data, catalog, or prompt access).
   */
  public resolveContext(
    tokenOrHeader?: string | null,
    options: ResolveContextOptions = {}
  ): SecurityContext {
    if (options.oauth) {
      const oauthCtx = this.resolveFromOAuth(options.oauth);
      if (oauthCtx) return oauthCtx;
    }

    const raw = typeof tokenOrHeader === "string" ? tokenOrHeader.trim() : "";

    if (!raw) {
      if (isInsecureDemoModeEnabled(options.allowInsecureDemo)) {
        return {
          principal: "insecure_demo_viewer",
          role: "public_viewer",
          authenticated: false,
          authSource: "insecure_demo",
          scopes: ["db:read:metadata"],
          allowedTools: [...this.roleTools.public_viewer],
        };
      }
      return {
        principal: "unauthenticated",
        role: "unauthenticated",
        authenticated: false,
        authSource: "none",
        scopes: [],
        allowedTools: [...this.roleTools.unauthenticated],
        denialReason:
          "Missing authentication credentials (default-deny active).",
      };
    }

    let cleanToken = raw;
    if (cleanToken.toLowerCase().startsWith("bearer ")) {
      cleanToken = cleanToken.slice(7).trim();
    }

    if (!cleanToken) {
      return {
        principal: "unauthenticated",
        role: "unauthenticated",
        authenticated: false,
        authSource: "none",
        scopes: [],
        allowedTools: [...this.roleTools.unauthenticated],
        denialReason: "Empty Bearer token supplied.",
      };
    }

    const candidateDigest = sha256Buffer(cleanToken);

    // 1. Check production-safe env-configured API keys (constant-time SHA-256 compare)
    const envMatch = matchDigestRecord(candidateDigest, getEnvApiKeyEntries());
    if (envMatch) {
      if (!this.isKnownRole(envMatch.role)) {
        return this.unknownRoleContext(envMatch.principal, envMatch.role, "token");
      }
      return {
        principal: envMatch.principal,
        role: envMatch.role,
        authenticated: true,
        authSource: "token",
        scopes: [...envMatch.scopes],
        allowedTools: [...this.roleTools[envMatch.role]],
        ...(envMatch.tenantId ? { tenantId: envMatch.tenantId } : {}),
      };
    }

    // 2. Check static demo tokens ONLY when explicitly enabled outside production
    if (isDemoTokensEnabled(options.allowDemoTokens)) {
      const demoMatch = matchDigestRecord(candidateDigest, DEMO_TOKEN_DIGESTS);
      if (demoMatch) {
        return {
          principal: demoMatch.principal,
          role: demoMatch.role,
          authenticated: true,
          authSource: "token",
          scopes: [...demoMatch.scopes],
          allowedTools: [...this.roleTools[demoMatch.role]],
        };
      }
    }

    // Invalid or disallowed credentials ALWAYS fail closed
    return {
      principal: "unauthenticated",
      role: "unauthenticated",
      authenticated: false,
      authSource: "none",
      scopes: [],
      allowedTools: [...this.roleTools.unauthenticated],
      denialReason: "Unrecognized or invalid authentication token.",
    };
  }

  public resolveFromOAuth(oauth: OAuthLikeContext): SecurityContext | null {
    const scopeSet = new Set<string>([
      ...(Array.isArray(oauth.scopes) ? oauth.scopes : []),
      ...(Array.isArray(oauth.permissions) ? oauth.permissions : []),
    ]);

    const userObj = (oauth.user ?? {}) as Record<string, unknown>;
    const payloadObj = (oauth.payload ?? {}) as Record<string, unknown>;
    const extraObj = (oauth.extra ?? {}) as Record<string, unknown>;
    const principal =
      (typeof userObj.email === "string" && userObj.email) ||
      (typeof userObj.sub === "string" && userObj.sub) ||
      (typeof payloadObj.sub === "string" && payloadObj.sub) ||
      oauth.clientId ||
      "oauth_authenticated_principal";
    // `user.tenant_id` is set by the configured OAuth provider from the
    // operator-chosen tenant claim, so it takes precedence over well-known claims.
    const tenantId = validateTenantId(
      userObj.tenant_id ??
        payloadObj.tenant_id ??
        payloadObj.org_id ??
        payloadObj.tid ??
        userObj.org_id ??
        extraObj.tenant_id
    );

    // Candidate roles: explicit db:role:<name> grants for roles the policy
    // defines, plus the legacy built-in scope ladder. The highest rank wins.
    const candidates: string[] = [];
    for (const scope of scopeSet) {
      if (scope.startsWith(ROLE_SCOPE_PREFIX)) {
        const name = scope.slice(ROLE_SCOPE_PREFIX.length);
        if (this.isKnownRole(name)) candidates.push(name);
      }
    }
    if (
      scopeSet.has("db:audit:read") ||
      scopeSet.has("db:pii:access") ||
      scopeSet.has("admin")
    ) {
      candidates.push("admin");
    } else if (scopeSet.has("db:execute:analytics") || scopeSet.has("analyst")) {
      candidates.push("analyst");
    } else if (scopeSet.has("db:read:metadata") || scopeSet.has("viewer")) {
      candidates.push("public_viewer");
    }
    let role: UserRole = "unauthenticated";
    for (const candidate of candidates) {
      if (
        this.isKnownRole(candidate) &&
        (role === "unauthenticated" || this.rankOf(candidate) > this.rankOf(role))
      ) {
        role = candidate;
      }
    }

    if (role === "unauthenticated") {
      return {
        principal: String(principal),
        role: "unauthenticated",
        authenticated: false,
        authSource: "oauth",
        scopes: [...scopeSet],
        allowedTools: [...this.roleTools.unauthenticated],
        ...(tenantId ? { tenantId } : {}),
        denialReason:
          "Verified OAuth token lacks required mcp-secure-db scopes.",
      };
    }

    return {
      principal: String(principal),
      role,
      authenticated: true,
      authSource: "oauth",
      scopes: [...scopeSet],
      allowedTools: [...this.roleTools[role]],
      ...(tenantId ? { tenantId } : {}),
    };
  }

  public canAccessTool(role: UserRole, toolName: string): boolean {
    const allowed = Object.hasOwn(this.roleTools, role)
      ? this.roleTools[role]
      : [];
    return allowed.includes(toolName);
  }

  public canReadCatalog(role: UserRole): boolean {
    return this.canAccessResource(role, "schema://catalog");
  }

  public canAccessResource(role: UserRole, uri: string): boolean {
    const allowed = Object.hasOwn(this.roleResources, role)
      ? this.roleResources[role]
      : [];
    return allowed.includes(uri);
  }

  public canAccessPrompt(role: UserRole, promptName: string): boolean {
    const allowed = Object.hasOwn(this.rolePrompts, role)
      ? this.rolePrompts[role]
      : [];
    return allowed.includes(promptName);
  }

  public filterTools<T extends { name: string }>(
    role: UserRole,
    tools: T[]
  ): T[] {
    const allowed = new Set(
      Object.hasOwn(this.roleTools, role) ? this.roleTools[role] : []
    );
    return tools.filter((t) => allowed.has(t.name));
  }

  public filterResources<T extends { uri: string }>(
    role: UserRole,
    resources: T[]
  ): T[] {
    const allowed = new Set(
      Object.hasOwn(this.roleResources, role) ? this.roleResources[role] : []
    );
    return resources.filter((r) => allowed.has(r.uri));
  }

  public filterPrompts<T extends { name: string }>(
    role: UserRole,
    prompts: T[]
  ): T[] {
    const allowed = new Set(
      Object.hasOwn(this.rolePrompts, role) ? this.rolePrompts[role] : []
    );
    return prompts.filter((p) => allowed.has(p.name));
  }
}

export const rbacManager = new RBACManager();
