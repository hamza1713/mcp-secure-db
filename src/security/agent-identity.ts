/**
 * Agent identity (Phase 2 M1): who is acting for the user.
 *
 * The agent is read from verified token claims only: a nested `act` chain
 * (RFC 8693 delegation), `azp`, or `client_id`, in the order the policy sets.
 * Self-reported data (model name, client name) is recorded but never used for
 * a permission decision.
 */
import type { RequestIdentity, SecurityContext } from "../types.js";
import type { ResolvedAgentIdentity, ResolvedPolicy } from "../policy/loader.js";
import { AGENT_ID_REGEX } from "../policy/schema.js";
import { findGrant } from "../policy/loader.js";
import { grantKeyFor } from "./identity.js";

/** Longest self-reported string kept in records. */
export const MAX_UNTRUSTED_LENGTH = 128;

/**
 * Makes a self-reported or unvalidated string safe to record: control and
 * format characters removed, whitespace collapsed, length capped.
 */
export function sanitizeUntrusted(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const cleaned = value
    .replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, MAX_UNTRUSTED_LENGTH);
  return cleaned.length > 0 ? cleaned : undefined;
}

export interface AgentClaims {
  /** The acting agent (outermost actor), when the token names one. */
  agentId?: string;
  /** Delegation chain, outermost actor first (from nested `act`). */
  actChain: string[];
  /** The token has no human user behind it (client credentials). */
  standalone: boolean;
  /** Set when the claims must be rejected outright. */
  error?: string;
}

function actorName(act: Record<string, unknown>): string | undefined {
  const name = act.sub ?? act.client_id ?? act.azp;
  return typeof name === "string" && name.trim() ? name.trim() : undefined;
}

/**
 * Reads the agent from verified claims. `clientId` is the verifier's own
 * client id for the token, used when the payload carries no `client_id`.
 */
export function extractAgentClaims(
  payload: Record<string, unknown> | undefined,
  clientId: string | undefined,
  cfg: ResolvedAgentIdentity
): AgentClaims {
  const claims = payload ?? {};
  const actChain: string[] = [];

  let act: unknown = claims.act;
  while (act !== undefined && act !== null) {
    if (typeof act !== "object" || Array.isArray(act)) {
      return { actChain, standalone: false, error: "Malformed 'act' claim." };
    }
    if (actChain.length >= cfg.maxActDepth) {
      return {
        actChain,
        standalone: false,
        error: `Delegation chain is deeper than the allowed ${cfg.maxActDepth} levels.`,
      };
    }
    const name = actorName(act as Record<string, unknown>);
    if (!name) return { actChain, standalone: false, error: "An 'act' claim names no actor." };
    actChain.push(sanitizeUntrusted(name) ?? name.slice(0, MAX_UNTRUSTED_LENGTH));
    act = (act as Record<string, unknown>).act;
  }

  const clientIdClaim =
    typeof claims.client_id === "string"
      ? claims.client_id
      : typeof claims.clientId === "string"
        ? claims.clientId
        : clientId;

  let agentId: string | undefined;
  let source: "act" | "azp" | "client_id" | undefined;
  for (const src of cfg.claimOrder) {
    const value =
      src === "act" ? actChain[0] : src === "azp" ? claims.azp : clientIdClaim;
    if (typeof value === "string" && value.trim()) {
      agentId = value.trim();
      source = src;
      break;
    }
  }

  // The user's own app (e.g. a web console) is not an agent, unless it
  // delegated through `act`, in which case the actor is the agent.
  if (agentId && source !== "act" && cfg.directClients.includes(agentId)) {
    return { actChain, standalone: false };
  }

  // Heuristic for tokens with no human user: no delegation, and the subject is
  // the client itself or the IdP marks the grant as client credentials.
  const sub = typeof claims.sub === "string" ? claims.sub : undefined;
  const username =
    typeof claims.preferred_username === "string" ? claims.preferred_username : "";
  const standalone =
    actChain.length === 0 &&
    !!agentId &&
    (claims.gty === "client-credentials" ||
      sub === agentId ||
      (typeof claims.client_id === "string" && claims.client_id === agentId) ||
      username.startsWith("service-account-"));

  return { ...(agentId ? { agentId } : {}), actChain, standalone };
}

export interface UntrustedClientInfo {
  modelClaimed?: string;
  clientInfo?: string;
}

/** Reads self-reported model and client details from a request context. */
export function readUntrustedClientInfo(ctx: any): UntrustedClientInfo {
  const out: UntrustedClientInfo = {};
  try {
    const meta = ctx?.params?._meta;
    const model = sanitizeUntrusted(
      meta?.["mcp-secure-db/model"] ?? meta?.["io.modelcontextprotocol/model"]
    );
    if (model) out.modelClaimed = model;
  } catch {
    // ignore unreadable metadata
  }
  try {
    const info = typeof ctx?.client?.info === "function" ? ctx.client.info() : undefined;
    const name = sanitizeUntrusted(info?.name);
    const version = sanitizeUntrusted(info?.version);
    const joined = sanitizeUntrusted([name, version].filter(Boolean).join("/"));
    if (joined) out.clientInfo = joined;
  } catch {
    // ignore clients without handshake info
  }
  return out;
}

export interface AgentPolicyInput {
  claims: AgentClaims;
  untrusted?: UntrustedClientInfo;
  /** Tools a grant key may call (from the RBAC manager). */
  toolsFor: (grantKey: string) => string[];
}

function identityFor(
  secCtx: SecurityContext,
  baseRole: string,
  input: AgentPolicyInput,
  agentId: string | undefined
): RequestIdentity {
  return {
    userPrincipal: secCtx.principal,
    baseRole,
    ...(secCtx.tenantId ? { tenantId: secCtx.tenantId } : {}),
    authSource: secCtx.authSource,
    ...(agentId ? { agentId } : {}),
    actChain: [...input.claims.actChain],
    ...(input.untrusted?.modelClaimed ? { modelClaimed: input.untrusted.modelClaimed } : {}),
    ...(input.untrusted?.clientInfo ? { clientInfo: input.untrusted.clientInfo } : {}),
  };
}

function denied(
  secCtx: SecurityContext,
  input: AgentPolicyInput,
  agentId: string | undefined,
  reason: string
): SecurityContext {
  return {
    principal: secCtx.principal,
    role: "unauthenticated",
    authenticated: false,
    authSource: secCtx.authSource,
    scopes: [],
    allowedTools: input.toolsFor("unauthenticated"),
    ...(secCtx.tenantId ? { tenantId: secCtx.tenantId } : {}),
    denialReason: reason,
    identity: identityFor(secCtx, secCtx.role, input, agentId),
    grantKey: "unauthenticated",
  };
}

/**
 * Applies the policy's agent rules to a resolved user context and returns the
 * context with its identity and grant key. Rules, in order:
 *
 * 1. Agent handling off, or a failed authentication: the user alone.
 * 2. Invalid claims (malformed or too-deep `act`): denied.
 * 3. No agent: the user acting directly.
 * 4. A declared agent: its (role, agent) grant, or denied if the policy derived
 *    none; a standalone token needs `allow_standalone` and uses `standalone_role`.
 * 5. An undeclared agent: denied, or treated as the user when `unknown: as_user`.
 */
export function applyAgentPolicy(
  secCtx: SecurityContext,
  policy: Pick<ResolvedPolicy, "agents" | "agentIdentity" | "grants">,
  input: AgentPolicyInput
): SecurityContext {
  const cfg = policy.agentIdentity;
  const { claims } = input;
  const recordedAgent = claims.agentId
    ? (sanitizeUntrusted(claims.agentId) ?? undefined)
    : undefined;

  if (!cfg.enabled) {
    return {
      ...secCtx,
      identity: identityFor(secCtx, secCtx.role, input, undefined),
      grantKey: grantKeyFor(secCtx.role),
    };
  }

  if (claims.error) {
    return denied(secCtx, input, recordedAgent, `Agent identity rejected: ${claims.error}`);
  }

  const agentId = claims.agentId;
  const declared =
    agentId !== undefined &&
    AGENT_ID_REGEX.test(agentId) &&
    Object.hasOwn(policy.agents, agentId);

  if (!agentId) {
    if (secCtx.role === "unauthenticated") return denied(secCtx, input, undefined, secCtx.denialReason ?? "Not authenticated.");
    return {
      ...secCtx,
      identity: identityFor(secCtx, secCtx.role, input, undefined),
      grantKey: grantKeyFor(secCtx.role),
    };
  }

  if (declared) {
    const agent = policy.agents[agentId];
    let baseRole = secCtx.role;
    if (claims.standalone) {
      if (!agent.allowStandalone || !agent.standaloneRole) {
        return denied(
          secCtx,
          input,
          agentId,
          `Agent '${agentId}' presented a token with no user behind it, and allow_standalone is off.`
        );
      }
      baseRole = agent.standaloneRole;
    } else if (secCtx.role === "unauthenticated") {
      return denied(secCtx, input, agentId, secCtx.denialReason ?? "Not authenticated.");
    }
    const grantKey = findGrant(policy, baseRole, agentId);
    if (!grantKey) {
      return denied(
        secCtx,
        input,
        agentId,
        `Agent '${agentId}' may not act for role '${baseRole}'.`
      );
    }
    return {
      ...secCtx,
      role: baseRole,
      authenticated: true,
      allowedTools: input.toolsFor(grantKey),
      identity: identityFor(secCtx, baseRole, input, agentId),
      grantKey,
    };
  }

  // Undeclared agent.
  if (cfg.unknown === "deny") {
    return denied(
      secCtx,
      input,
      recordedAgent,
      `Agent '${recordedAgent ?? "unknown"}' is not declared in the policy (unknown agents are denied).`
    );
  }
  if (secCtx.role === "unauthenticated") {
    return denied(secCtx, input, recordedAgent, secCtx.denialReason ?? "Not authenticated.");
  }
  return {
    ...secCtx,
    identity: identityFor(secCtx, secCtx.role, input, recordedAgent),
    grantKey: grantKeyFor(secCtx.role),
  };
}
