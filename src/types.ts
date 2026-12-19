/**
 * Core types and interfaces for mcp-secure-db
 */

/** Roles every policy has (empty grants unless configured). */
export type BuiltinRole = "public_viewer" | "analyst" | "admin";

/**
 * A caller's role: `unauthenticated`, a built-in role, or a custom role
 * declared in the policy file. `(string & {})` keeps literal autocompletion
 * while allowing policy-defined names.
 */
export type UserRole = "unauthenticated" | BuiltinRole | (string & {});

export type AuthSource = "oauth" | "token" | "stdio_local" | "insecure_demo" | "none";

/**
 * Who is behind one call, resolved once from verified credentials.
 * Agent, act chain, model and client fields are empty until agent identity
 * (Phase 2 M1) populates them; model and client info are self-reported and
 * never used for permission decisions.
 */
export interface RequestIdentity {
  /** The human or service principal the call acts for. */
  userPrincipal: string;
  /** The user's role before any agent narrowing. */
  baseRole: UserRole;
  tenantId?: string;
  authSource: AuthSource;
  /** Verified agent (OAuth client) acting for the user, when known. */
  agentId?: string;
  /** Delegation chain from nested `act` claims, outermost actor first. */
  actChain: string[];
  /** Model name the client claims to run. Untrusted. */
  modelClaimed?: string;
  /** Client name/version from the MCP handshake. Untrusted. */
  clientInfo?: string;
}

export interface SecurityContext {
  subject?: string;
  principal: string;
  role: UserRole;
  authenticated: boolean;
  authSource: AuthSource;
  scopes: string[];
  allowedTools: string[];
  tenantId?: string;
  denialReason?: string;
  /** Set by the request identity resolver. */
  identity?: RequestIdentity;
  /**
   * Internal key every enforcement point looks permissions up by. Equals the
   * role until agent grants exist; never written to audit, metrics or traces.
   */
  grantKey?: string;
}

export interface ColumnMetadata {
  name: string;
  type: string;
  isPII: boolean;
  description: string;
}

export interface TableMetadata {
  name: string;
  description: string;
  adminOnly: boolean;
  rowCount: number;
  columns: ColumnMetadata[];
}

export interface SqliteSecurityControlsReport {
  engine: string;
  workerThread: boolean;
  readOnlyOpen?: boolean;
  defensiveMode: boolean;
  loadExtensionDisabled: boolean;
  queryOnlyPragma: number;
  trustedSchemaPragma: number;
  cellSizeCheckPragma: number;
  maxPageCountPragma: number;
  tempStorePragma: number;
  authorizerActive: boolean;
  workerResourceLimits: {
    maxOldGenerationSizeMb: number;
    maxYoungGenerationSizeMb: number;
    codeRangeSizeMb: number;
    stackSizeMb: number;
  };
}

export interface QueryExecutionResult {
  query: string;
  executionTimeMs: number;
  rowCount: number;
  limitApplied: number;
  columns: string[];
  rows: Record<string, unknown>[];
  authorizerOperations: number;
  untrustedData: boolean;
  untrustedDataNotice: string;
  /** Groups withheld because they covered fewer than aggregates.min_group_size entities. */
  suppressedGroups?: number;
  sandbox: {
    engine: string;
    workerThread: boolean;
    workerMaxOldGenMb: number;
    sqliteMaxPageCount: number;
    timeoutMs: number;
    externalAccess: boolean;
    role: UserRole;
  };
}

export interface SqliteWorkerPoolStats {
  poolSize: number;
  activeWorkers: number;
  busyWorkers: number;
  queuedQueries: number;
  totalTerminations: number;
}

export type AuditStatus =
  | "SUCCESS"
  | "BLOCKED_AUTH"
  | "BLOCKED_RBAC"
  | "BLOCKED_AST"
  | "BLOCKED_AUTHORIZER"
  | "BLOCKED_RESULT_POLICY"
  | "BLOCKED_RATE_LIMIT"
  | "TIMEOUT"
  | "ERROR"
  | "ROTATION_ANCHOR"
  /** Candidate result, before row charging and transport handoff. */
  | "RELEASE_INTENT"
  /** Held until an approval bound to this exact request is presented. */
  | "PENDING_APPROVAL"
  /** Ran with a valid approval, or an approval was granted. */
  | "APPROVED"
  /** An approval was refused, withdrawn, or presented but invalid. */
  | "DENIED_APPROVAL"
  /** Break-glass started, or a query skipped an approval rule under it. */
  | "BREAK_GLASS";

export interface AuditLogEntry {
  id: string;
  timestamp: string;
  requestId?: string;
  principal: string;
  /** Caller role, or "system" for entries the gateway writes itself (e.g. rotation anchors). */
  role: UserRole | "system";
  /** Verified agent acting for the principal, when there is one. */
  agentId?: string;
  /** Delegation chain from nested `act` claims, outermost actor first. */
  actChain?: string[];
  /** Self-reported by the client; sanitized, never used for decisions. */
  modelClaimed?: string;
  /** Self-reported by the client; sanitized, never used for decisions. */
  clientInfo?: string;
  tenantId?: string;
  tool?: string;
  query: string;
  status: AuditStatus;
  executionTimeMs?: number;
  rowCount?: number;
  reason?: string;
  ruleFired?: string;
  persisted?: boolean;
  seq?: number;
  prevHash?: string;
  entryHash?: string;
  hashAlg?: "sha256" | "hmac-sha256";
}

/** A PII output column the gateway masks or tokenizes (policy pii.transforms). */
export interface TransformedOutput {
  /** Output column name as the client sees it. */
  output: string;
  table: string;
  column: string;
  kind: "email" | "last4" | "redact" | "tokenize";
  /** 1-based projection column index so duplicate-name disambiguation cannot misalign masking. */
  position?: number;
}

export interface ValidationResult {
  valid: boolean;
  sanitizedQuery?: string;
  astType?: string;
  tablesAccessed: string[];
  columnsAccessed: string[];
  functionsUsed?: string[];
  limitInjected?: number;
  defaultLimitApplied?: boolean;
  violationReason?: string;
  /** PII columns selected for masking (pii_mode: transform). */
  transformedOutputs?: TransformedOutput[];
  /** 1-based column positions corresponding 1:1 with `transformedOutputs`. */
  transformedPositions?: number[];
  /** The top-level query has an ORDER BY. */
  orderedOutput?: boolean;
  /** Hidden per-group entity count added for aggregate-only access. */
  groupSizeColumn?: string;
  /** Non-aggregate GROUP BY output column names (lowercase), for privacy post-processing. */
  groupByColumns?: string[];
}
