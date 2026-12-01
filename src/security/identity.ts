import type { RequestIdentity, SecurityContext, UserRole } from "../types.js";

/**
 * Separates a base role from an agent id inside an internal grant key such as
 * `analyst~claude_agent`. Role names cannot contain it (see the policy schema's
 * role-name pattern), so a grant key never collides with a role.
 */
export const GRANT_KEY_SEPARATOR = "~";

/** Internal grant key for a (role, agent) pair. Without an agent it is the role itself. */
export function grantKeyFor(role: UserRole, agentId?: string): string {
  return agentId ? `${role}${GRANT_KEY_SEPARATOR}${agentId}` : role;
}

/**
 * The base role inside a grant key. Records (audit, metrics, traces) store this,
 * never the combined key, so agent ids stay in their own fields.
 */
export function baseRoleOf(roleOrGrantKey: string): string {
  const i = roleOrGrantKey.indexOf(GRANT_KEY_SEPARATOR);
  return i === -1 ? roleOrGrantKey : roleOrGrantKey.slice(0, i);
}

/** The agent inside an agent grant key, or undefined for a plain role. */
export function agentGrantOf(secCtx: SecurityContext): string | undefined {
  const key = secCtx.grantKey ?? secCtx.role;
  const i = key.indexOf(GRANT_KEY_SEPARATOR);
  return i === -1 ? undefined : key.slice(i + 1);
}

/** The key enforcement points look permissions up by. */
export function grantOf(secCtx: SecurityContext): string {
  return secCtx.grantKey ?? secCtx.role;
}

/** Builds the identity record for a context resolved without agent information. */
export function buildRequestIdentity(secCtx: SecurityContext): RequestIdentity {
  return {
    userPrincipal: secCtx.principal,
    baseRole: secCtx.role,
    ...(secCtx.tenantId ? { tenantId: secCtx.tenantId } : {}),
    authSource: secCtx.authSource,
    actChain: [],
  };
}

/**
 * Returns a copy of the context with its identity and grant key filled in.
 * A context that already carries both (agent resolution ran) is kept as is.
 */
export function attachIdentity(secCtx: SecurityContext): SecurityContext {
  if (secCtx.identity && secCtx.grantKey) return { ...secCtx };
  const identity = buildRequestIdentity(secCtx);
  return {
    ...secCtx,
    identity,
    grantKey: grantKeyFor(identity.baseRole, identity.agentId),
  };
}

export type AuthContextResolver = (
  explicitToken?: string | null,
  ctx?: any
) => SecurityContext;

/**
 * The object a call's credentials hang off: the verified auth object when
 * OAuth is active, otherwise the HTTP request. Both live exactly as long as one
 * request, so a cache keyed on them cannot leak identity between requests.
 */
function cacheAnchor(ctx: any): object | undefined {
  const auth = ctx?.auth;
  if (auth && typeof auth === "object") return auth;
  const req = ctx?.request ?? ctx?.req;
  if (req && typeof req === "object") return req;
  return undefined;
}

export interface RequestIdentityResolver {
  (explicitToken?: string | null, ctx?: any): SecurityContext;
  /** Number of times the underlying resolver actually ran (for tests). */
  readonly resolutions: number;
}

/**
 * Wraps a pure credential resolver so each call resolves identity once.
 *
 * The underlying resolver must depend only on (token, verified auth/request),
 * never on mutable state, so a cached answer is always the answer a fresh
 * resolution would give. Results are cached per anchor object in a WeakMap and
 * sub-keyed by the explicit token; calls with no anchor are never cached.
 * Cached contexts are frozen so no handler can alter another's view.
 */
export function createRequestIdentityResolver(
  resolve: AuthContextResolver
): RequestIdentityResolver {
  const cache = new WeakMap<object, Map<string, SecurityContext>>();
  let resolutions = 0;

  const run = (explicitToken?: string | null, ctx?: any): SecurityContext => {
    resolutions++;
    const resolved = attachIdentity(resolve(explicitToken, ctx));
    Object.freeze(resolved.identity!.actChain);
    Object.freeze(resolved.identity);
    Object.freeze(resolved.scopes);
    Object.freeze(resolved.allowedTools);
    return Object.freeze(resolved);
  };

  const resolver = ((explicitToken?: string | null, ctx?: any) => {
    const anchor = cacheAnchor(ctx);
    if (!anchor) return run(explicitToken, ctx);
    const tokenKey = typeof explicitToken === "string" ? `t:${explicitToken}` : "none";
    let perAnchor = cache.get(anchor);
    if (!perAnchor) {
      perAnchor = new Map();
      cache.set(anchor, perAnchor);
    }
    const hit = perAnchor.get(tokenKey);
    if (hit) return hit;
    const fresh = run(explicitToken, ctx);
    perAnchor.set(tokenKey, fresh);
    return fresh;
  }) as RequestIdentityResolver;

  Object.defineProperty(resolver, "resolutions", { get: () => resolutions });
  return resolver;
}
