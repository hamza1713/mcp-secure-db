# mcp-secure-db: full project handoff

> **Historical snapshot.** This document describes a previous revision. Its measurements, release status, estimates and roadmap are historical. For this branch use [the evidence ledger](../docs/CLAIMS.md), the current README and fresh test results.

This document is written for whoever picks the project up next, human or AI model. It explains what the project is, everything done so far, how the code is laid out, the rules the project keeps, what is still open, and the proposed Phase 3 and Phase 4 work. Read it top to bottom once; afterwards use the section headings as a reference.

Last updated: 1 December 2026, right after release v1.0.0.

---

## 0. How to use this document

- **Scope.** The history below predates the current candidate. Validate outstanding roadmap items against [the ledger](CLAIMS.md).
- **Evidence.** Numbers about the project carry tags such as `[E:CLAIM-048]`. Each tag is a row in [CLAIMS.md](CLAIMS.md) that points to the test, benchmark or file proving it. Never add a number to the docs without a tag (see Section 10).
- **Two different "phase" numberings exist.** Read Section 2 before you look at old files.
- **Ground truth is the code.** If this document and the code disagree, the code wins; then fix this document.

---

## 1. The project in one page

**What it is.** `mcp-secure-db` is an open-source (MIT) Model Context Protocol (MCP) server and policy gateway written in TypeScript. AI assistants (Claude, ChatGPT, Gemini, Cursor and others) connect to it over MCP (HTTP or stdio) and run **read-only analytical SQL** against **SQLite** or **PostgreSQL**. Every query passes six independent safety layers enforced in code, never by an AI model, and every decision is written to a tamper-evident audit log.

**The problem it solves.** An AI agent is an untrusted caller steered by text. Text hidden in a document, chat or database row (prompt injection) can make it read data it should not, or try to change or destroy data. Real MCP database servers have been bypassed (Anthropic's archived reference PostgreSQL server; an AWS Labs PostgreSQL server denylist gap patched in 2026). This project answers with defence in depth: parsed-SQL allowlists instead of keyword blocklists, several layers that each fail closed, and evidence for every claim.

**The six layers** (each can refuse a query on its own):

| Layer | What it does |
|---|---|
| 1. Role check (RBAC) | Default-deny identity; tools, resources and prompts filtered per role on the MCP wire. |
| 2. SQL validator | Lexical scanner plus syntax-tree (AST) validation. SQLite uses `node-sql-parser`; PostgreSQL uses the official parser via `libpg-query` (WASM). Allowlists for tables, columns, functions; LIMIT injected or clamped. |
| 3. Engine hardening | SQLite: read-only/defensive settings plus a per-statement authorizer callback. PostgreSQL: `BEGIN READ ONLY`, `SET LOCAL ROLE` to a least-privilege role, schema allowlist, row-level security. |
| 4. Worker sandbox | SQLite queries run in a worker thread killed at a hard deadline, with V8 heap limits. PostgreSQL uses `statement_timeout`. |
| 5. Result check | Output column names and cell values scanned for PII and secrets; results tagged untrusted; (Phase 2) masking, group-size suppression, injection scanning, boundary markers. |
| 6. Budgets and audit | Per-principal query and row budgets (memory or Redis); hash-chained JSONL audit log with a verify command. |

**Status snapshot (1 December 2026).**

| Item | State |
|---|---|
| Version | **v1.0.0** released: GitHub release, npm package `mcp-secure-db`, container image on GHCR, Helm chart. |
| Roadmap | Phase 1 complete. Phase 2 complete. **Phase 3 next.** Phase 4 after that. |
| Tests | Run `pnpm test` for the default suite and `pnpm run test:integration` with disposable services for live coverage [E:CLAIM-048]. |
| Claims ledger | 94 entries (CLAIM-001 to CLAIM-094). |
| Repository | `github.com/hamza1713/mcp-secure-db` (public), default branch `main`. |
| Open pull requests | None of ours; release-please opens the next release PR automatically after new conventional commits. |

---

## 2. Naming traps: two phase numberings

1. **Remediation phases 0 to 4.1** (the early history). The project started as a demo whose claims were audited and then made true. [CHANGELOG-CLAIMS.md](CHANGELOG-CLAIMS.md) records this as "Phase 0 Baseline and Ledger", "Phase 1 Claims Linter", "Phase 2 P0 Engineering Fixes", "Phase 3 Evidence", "Phase 4 Defense in Depth", "Phase 4.1 PostgreSQL Adapter". Old test files such as `tests/phase2-libpg-query.test.ts`, `tests/phase3-multi-tenant-rls.test.ts` and `tests/phase1-hardening.test.ts` belong to this numbering.
2. **Roadmap phases 1 to 4** (current). Phase 1 "Deploy at scale", Phase 2 "Features buyers ask for", Phase 3 "Market expansion", Phase 4 "From open-source project to product". Test files for these use the milestone in the name: `tests/phase1-m0-…`, `tests/phase1-m1-…`, `tests/phase2-m0-…` to `tests/phase2-m5-…`.

When someone says "Phase 2" today they mean the roadmap phase (agent identity, approvals, masking, group size, injection scanning).

---

## 3. Timeline of everything done

### 3.1 Remediation (before the roadmap)
- **Baseline and claims ledger.** Every claim in README, Dockerfile, package.json, docs and source was catalogued in `docs/CLAIMS.md` with a status (`SUPPORTED`, `PARTIAL`, `UNSUPPORTED`, `UNVERIFIED`, `REMOVED`). Findings went to `docs/FINDINGS.md`, open questions to `docs/OPEN_QUESTIONS.md`.
- **Claims linter.** `scripts/claims-lint.ts` fails CI on untagged numbers, unsupported evidence and inflated wording [E:CLAIM-037].
- **Engineering fixes** that made the core claims true: real AST validation, SQLite authorizer, worker sandbox, result policy, rate limiting, persistent audit.
- **Evidence:** differential testing against the real engine [E:CLAIM-040], fuzzing [E:CLAIM-041], a categorised bypass corpus [E:CLAIM-039], a validator benchmark [E:CLAIM-022], a self red-team suite [E:CLAIM-042].
- **Defence in depth and containment**, then the **PostgreSQL adapter** with pool, read-only transactions, `SET LOCAL ROLE`, column grants and the `libpg-query` validator [E:CLAIM-043].
- Also present from this era: declarative `policy.yaml` with live schema introspection [E:CLAIM-056], parameterised templates and templates-only mode [E:CLAIM-058], stdio transport, health/readiness probes [E:CLAIM-059], hash-chained audit with verify [E:CLAIM-060], Prometheus metrics [E:CLAIM-061], multi-tenant isolation with PostgreSQL RLS [E:CLAIM-062], SQLite worker pool, a security showcase script.

### 3.2 Roadmap Phase 1: Deploy at scale (complete; merged through PRs #3 to #7)
- **M0 Security fixes and CI hygiene:** PII access decided by policy, never by role name [E:CLAIM-065]; per-role views [E:CLAIM-066]; admins no longer bypass the tenant requirement silently (`bypass_tenant_requirement` must be set) [E:CLAIM-067]; audit history kept across rotation (segments `audit.jsonl.seg-<seq>`) [E:CLAIM-068].
- **M1 Custom roles, packaging, graceful shutdown:** any role name in the policy (up to 32), `db:role:<name>` scopes, rank-based precedence [E:CLAIM-069], startup check that the gateway can assume every role's `pg_role` [E:CLAIM-070], npm packaging, graceful shutdown that drains in-flight calls [E:CLAIM-072]. Breaking: `UserRole` became an open string.
- **M2 Shared rate limits and observability:** `RateLimitStore` interface with memory and Redis stores, Lua scripts for atomic consume, fail closed if Redis is unreachable [E:CLAIM-073] [E:CLAIM-074]; OpenTelemetry spans per tool call and audit export [E:CLAIM-075] [E:CLAIM-076]. Breaking: `RateLimiter` became async with `(limits, options)`.
- **M3 Live sign-in tests and load tests:** a Keycloak 26.4 realm in CI with real tokens (wrong audience, expired, tampered) and guides for Okta, Entra ID, Auth0 in `docs/OAUTH_IDP_SETUP.md` [E:CLAIM-077]; k6 load tests against two replicas behind nginx with PostgreSQL and Redis; published results in `docs/LOAD_TESTING.md` [E:CLAIM-078]; PostgreSQL pool metrics and audited connection failures [E:CLAIM-079].
- **M4 Release pipeline:** release-please, npm publish with provenance, GHCR container image, Helm chart (`.github/workflows/release.yml`, `docs/RELEASING.md`).

### 3.3 Documentation pass (PR #2, merged)
- README cut down to a concise landing page; long-form detail moved to [REFERENCE.md](REFERENCE.md); design decisions in [DECISIONS.md](DECISIONS.md); the threat model mapped to the official OWASP MCP Top 10 (2025) in [THREAT_MODEL.md](THREAT_MODEL.md).

### 3.4 Roadmap Phase 2: Features buyers ask for (complete; PR #8, then release v1.0.0 via PR #9)
Six milestones, all merged together in one PR (the plan said one PR per milestone; they were built back to back on one branch). Details in Section 9. Claims CLAIM-080 to CLAIM-094.

### 3.5 Operations done on 1 December 2026
- Local branches from Phase 1 deleted; invalid load-test result files removed.
- PR #2 conflict resolved and merged; PR #8 (Phase 2) merged after resolving a README conflict (Phase 2 detail moved into `docs/REFERENCE.md` sections 6.3 and 8.6 to 8.9).
- Repository setting "Allow GitHub Actions to create and approve pull requests" switched on (release-please needs it; it had failed with "GitHub Actions is not permitted to create or approve pull requests").
- `NPM_TOKEN` secret set by the owner. The first token was accidentally saved as a secret *name*; that secret was deleted and the token revoked. npm first refused the publish with 403 (two-factor authentication); a granular token with "bypass 2FA" fixed it.
- Release PR #9 merged: **v1.0.0** published to GitHub, npm, GHCR and the Helm chart registry. npm briefly showed only a `0.0.0-stage` version (registry propagation); 1.0.0 is now `latest`. The `0.0.0-stage` version still exists and can be deprecated.
- Stakeholder report (PDF) written and later updated for v1.0.0 (see "Documents" in Section 10).

---

## 4. Code map

```
src/
  index.ts                 MCP server: auth resolution, middleware, all tool handlers, approval gate,
                           result delivery (scan + markers), template tools, HTTP routes (/metrics, probes)
  cli.ts                   CLI: --transport stdio|http, --stdio-role/--stdio-tenant, --validate-policy, --verify-audit
  types.ts                 Shared types: SecurityContext, RequestIdentity, AuditLogEntry/AuditStatus,
                           ValidationResult (incl. transformedOutputs, groupSizeColumn), QueryExecutionResult
  version.ts
  policy/
    schema.ts              Zod schema of policy.yaml (roles, agents, agent_identity, approvals, break_glass,
                           pii (columns, auto_tag_patterns, transforms), aggregates, injection_scan, templates ...)
    loader.ts              Resolves the policy: roles, derived grants (role and role~agent), role-keyed maps
                           (roleAllowedTables, piiAccessRoles, piiTransformRoles, aggregateOnlyRoles, rate tiers),
                           approvals, break-glass, aggregates, injectionScan, demo policy
  security/
    identity.ts            RequestIdentity, grant keys (role~agent), per-call cached resolver (WeakMap)
    agent-identity.ts      Agent from verified claims (act chain, azp, client_id), standalone heuristic,
                           applyAgentPolicy, sanitising of self-reported strings
    rbac.ts                RBACManager: token/API-key/OAuth/stdio resolution, tool/resource/prompt filters
    oauth-provider.ts      OIDC/JWT provider for mcp-use (JWKS, issuer, audience, role and tenant claims)
    validator.ts           SQLite (node-sql-parser) validator, incl. masking placement and group-size injection
    pg-ast-validator.ts    PostgreSQL (libpg-query) validator, same features; group-size insertion by scanner
                           position and re-parse comparison (libpg-query has no deparser)
    policy.ts              Allowlists, demo PII columns, SQL limits
    result-policy.ts       Output PII/secret scanning (skips columns the gateway masked)
    pii-transform.ts       Masking (email, last4, redact) and tokenization (HMAC-SHA256, HKDF per tenant)
    group-size.ts          Hidden COUNT(DISTINCT entity_key), small-group suppression
    injection-scanner.ts   Seven heuristic detectors, redaction, boundary markers
    approvals.ts           Approval rules, request binding hash, memory and Redis approval stores, break-glass
    template-engine.ts     Template compile/validate/bind (named parameters, ctx.* values)
    rate-limiter.ts, rate-limit-store.ts, redis-rate-limit-store.ts
  database/
    query-engine.ts        QueryEngine interface + factory (SQLite or PostgreSQL); ExecutionContextOptions
    engine.ts              SQLite engine: worker pool, validation, masking/group post-processing, audit
    sqlite-worker-code.ts  Worker source (string): authorizer, origin-column PII check, per-statement transformAllow
    postgres-adapter.ts    PostgreSQL engine: pool, session SQL (READ ONLY, SET LOCAL ROLE, GUCs), post-processing
    audit.ts               Hash-chained audit logger, rotation, redaction, verify
    seed.ts                Demo schema (customers, api_usage, security_incidents, api_keys)
  observability/           logger.ts (NDJSON), metrics.ts (Prometheus), telemetry.ts (OpenTelemetry)
  lifecycle/shutdown.ts    Graceful shutdown and in-flight tracking
scripts/                   claims-lint.ts, verify-deps.ts, eval-injection/ (Claude/Gemini eval), security showcase,
                           gemini-live-tester.ts, build-stakeholder-report.py, seed-company-db.ts
tests/                     Unit tests (vitest); tests/integration/ needs PostgreSQL, Redis, Keycloak (CI);
                           tests/helpers/local-oauth.ts signs JWTs against a local JWKS
examples/policies/         Example policies incl. agents.policy.yaml and phase2-controls.policy.yaml
docker/, charts/mcp-secure-db/ (Helm), load/ (k6), bench/ (results JSON)
docs/                      CLAIMS, REFERENCE, THREAT_MODEL, DECISIONS, LOAD_TESTING, OAUTH_IDP_SETUP, RELEASING ...
```

Key libraries (all pinned exactly): `mcp-use` 2.12.2 (MCP server, serves requests statelessly), `node-sql-parser` 5.4.0, `libpg-query` 18.2.4, `pg`, `zod` 4, `@redis/client`, OpenTelemetry packages; dev: `vitest`, `tsx`, `typescript`, `@google/genai`, `@anthropic-ai/sdk` 1.14.0 (eval only). Node 24.12.0 or newer.

---

## 5. How a request flows

1. **Transport:** HTTP (`mcp-use` server, optional OAuth resource-server gate) or stdio (local trusted role from the CLI).
2. **Identity, once per call** (`createRequestIdentityResolver`): credentials resolve to a `SecurityContext` (principal, role, tenant). With agent handling on, `extractAgentClaims` + `applyAgentPolicy` add the agent and choose the **grant key** (`role` or `role~agent`). The result is frozen and cached per auth/request object, so middleware and handler share it.
3. **Middleware:** `tools/list` filtered by grant; `tools/call` refused if the grant lacks the tool; a trace span starts.
4. **Handler** (for `execute_analytical_sql` and templates): agent template check, **approval gate** (rules, break-glass, approval id), rate budgets (user budget, then user+agent budget).
5. **Engine:** tenant requirement check, validation (layer 2, incl. masking placement and group-size rewrite), execution (layers 3 and 4), post-processing in this order: small-group suppression, masking/tokenization, result policy (layer 5), audit.
6. **Delivery** (`deliverResult`): injection scan (flag, redact or block) and boundary markers; JSON returned to the client.

Enforcement code always looks permissions up by the grant key; audit, metrics and traces store only the base role plus separate agent fields.

---

## 6. Policy file reference (policy.yaml, version 1)

All sections except `version` and `roles` are optional. Validate with `node dist/cli.js --validate-policy --config <file>`.

| Section | Purpose | Main fields |
|---|---|---|
| `engine` | Database engine | `type` sqlite or postgres, `sqlite_path`, `connection_string_env`, `allowed_schemas`, `statement_timeout_ms`, `max_connections`, `worker_pool_size`, `ssl` |
| `tenant_isolation` | Per-tenant rows | `enabled`, `require_tenant_id`, `pg_tenant_setting`, `pg_principal_setting` |
| `adhoc_sql` | Free SQL | `enabled`, `allowed_roles`, `default_limit`, `max_rows`, `max_offset` |
| `roles` | Roles (built-ins public_viewer, analyst, admin always exist) | `tables`, `views`, `pg_role`, `allow_pii`, `pii_mode` (block or transform), `aggregate_only`, `can_read_audit`, `can_approve`, `can_break_glass`, `rank`, `bypass_tenant_requirement`, `rate_limit`, `validation_rate_limit` |
| `agent_identity` | How agents are read | `claim_order` (act, azp, client_id), `unknown` (deny or as_user), `max_act_depth`, `direct_clients` |
| `agents` | Declared agents, keyed by OAuth client id | `roles`, `max_role`, `tables`, `tools`, `allow_pii`, `pii_mode`, `aggregate_only`, `can_read_audit`, `bypass_tenant_requirement`, `rate_limit`, `validation_rate_limit`, `allow_standalone`, `standalone_role`, `pg_role_for` |
| `approvals` | Human approval | `rules` (name, level confirm, user_step_up or second_person, `when`: tables, agents, roles, row_limit_above, pii, outside_hours), `ttl_seconds`, `approver_clients`, `max_auth_age_seconds`, `allow_non_oauth_approvers` |
| `break_glass` | Emergency override | `enabled`, `max_ttl_seconds`, `min_reason_length` |
| `pii` | Personal data | `columns` (per table), `auto_tag_patterns`, `extra_sensitive_substrings`, `transforms` (`table.column`: email, last4, redact or tokenize) |
| `aggregates` | Minimum group size | `min_group_size`, `tables` (`entity_key` per table) |
| `injection_scan` | Returned-data scanning | `mode` (off, flag, redact, block; default flag), `boundary_markers` (default true) |
| `rate_limiting` | Budget store | `store` (memory or redis), `key_prefix`, `command_timeout_seconds` |
| `templates` | Fixed, parameterised queries exposed as tools | `name`, `description`, `allowed_roles`, `sql`, `parameters` |

Defaults that matter: unknown agents are denied once `agents` is non-empty; agents never get approval or break-glass rights; every agent capability is an intersection with the user's role, so an agent can only narrow.

Environment variables (all prefixed `MCP_SECURE_DB_`): `POLICY_PATH`, `ENGINE`, `SQLITE_PATH`, `API_KEYS` (JSON list of hashed or plain keys), `ALLOW_DEMO_TOKENS`, `INSECURE_DEMO`, `ALLOW_ARG_TOKEN`, `TOKEN`, `OAUTH_ISSUER`, `OAUTH_JWKS_URL`, `OAUTH_AUDIENCE`, `OAUTH_RESOURCE_URL`, `OAUTH_AUTHORIZATION_ENDPOINT`, `OAUTH_TOKEN_ENDPOINT`, `OAUTH_ROLE_CLAIM`, `OAUTH_ROLE_MAP`, `OAUTH_TENANT_CLAIM`, `OAUTH_TRUST_SCOPES`, `OAUTH_ALGORITHMS`, `RATE_LIMIT_STORE`, `REDIS_URL`, `REDIS_KEY_SECRET`, `AUDIT_PATH`, `AUDIT_HMAC_KEY`, `AUDIT_MAX_FILES`, `METRICS_TOKEN`, `METRICS_PUBLIC`, `OTEL_ENABLED`, `OTEL_INCLUDE_SQL`, `LOG_FORMAT`, `LOG_LEVEL`, `REQUEST_LOG`, `DRAIN_TIMEOUT_SECONDS`, `SHUTDOWN_DELAY_SECONDS`, `TOKENIZE_KEY` (needed when `tokenize` is used), `ALERT_WEBHOOK_URL` (break-glass alerts). `DATABASE_URL` holds the PostgreSQL connection string.

---

## 7. MCP surface

- **Tools:** `whoami`, `list_tables`, `describe_table`, `verify_query_safety`, `execute_analytical_sql` (accepts `approval_id`), `get_security_audit_log`; one tool per policy template (also accepts `approval_id`); when approvals are enabled: `list_pending_approvals`, `approve_query`, `deny_query`, and `break_glass` when break-glass is enabled.
- **Resources:** `schema://catalog`, `policy://security-rules`.
- **Prompts:** `executive_analytics`, `red_team_security_audit`.
- **HTTP routes:** `/mcp`, `/healthz`, `/readyz`, `/metrics` (admin or metrics token).
- Every result carries `untrustedData: true`, a notice, and (Phase 2) `dataBoundaryBegin` / `dataBoundaryEnd` around `rows`, plus `injectionScan`, `suppressedGroups` when relevant.

---

## 8. Phase 1 in more detail

See Section 3.2 for the milestone list and claims. Points a newcomer needs:
- The plan file and its decisions are summarised in `docs/DECISIONS.md` and `docs/REFERENCE.md`.
- Redis keys hash principals (optionally with `REDIS_KEY_SECRET`), one client per store, Lua with Redis `TIME` so replicas agree.
- The Keycloak test realm is `docker/keycloak/realm-mcp.json`; CI starts Keycloak 26.4 with `--import-realm`.
- Load-test numbers were measured on one laptop and describe that hardware only [E:CLAIM-078].

---

## 9. Phase 2 in detail

### M0 Identity resolved once, grant keys [E:CLAIM-080]
- `src/security/identity.ts`: `RequestIdentity` (user principal, base role, tenant, auth source, agent, act chain, model claimed, client info), `grantKeyFor(role, agent)` producing `role` or `role~agent` (`~` cannot appear in role names), `baseRoleOf`, `grantOf`, `agentGrantOf`.
- `createRequestIdentityResolver`: pure resolver cached per auth object or request object in a `WeakMap`, results frozen. Proven: one resolution per HTTP tool call.
- Every enforcement point (RBAC, engine, validator, rate limiter) receives the grant key. Audit, metrics and traces normalise to the base role (`baseRoleOf`).
- `assertGrantsRegistered` refuses startup if a grant key is missing from an enforcement map.

### M1 Users and agents as separate identities [E:CLAIM-081] [E:CLAIM-082] [E:CLAIM-083] [E:CLAIM-084] [E:CLAIM-085]
- Agent read only from verified claims: outermost actor of a nested `act` chain, then `azp`, then `client_id` (policy order). Chains deeper than `max_act_depth` or malformed are refused. `direct_clients` are the user's own apps (no agent).
- `deriveGrants` precomputes `role~agent` grants by intersection: tables (with optional `max_role` and `tables` ceilings), tools, PII, audit, tenant bypass, rate tiers (minimum). PostgreSQL role: `pg_role_for`, else a `max_role` nested inside the user's role, else the user's `pg_role` (then the validator enforces the narrower tables).
- Unknown agents denied by default once `agents` exists; tokens with no person behind them (heuristic: no `act` and subject equals the client, or `gty` client-credentials, or a `service-account-` username) need `allow_standalone` + `standalone_role`.
- Two budgets: per user (base tier) then per user+agent (agent tier).
- Self-reported model name (`_meta["mcp-secure-db/model"]`) and client info are sanitised (control and format characters removed, length capped) and recorded, never used for decisions or as metric labels.
- Templates are re-validated against a narrower agent grant before use (closes a PostgreSQL gap where the user's database role would allow the template's tables).
- Keycloak: realm roles via a User Realm Role mapper, `mcp-console` (user app), `mcp-agent` (standard token exchange enabled), `mcp-rogue-agent` (undeclared). Keycloak 26.4 standard token exchange sets `azp`, not `act`.

### M2 Human approval and break-glass [E:CLAIM-086] [E:CLAIM-087] [E:CLAIM-088] [E:CLAIM-089]
- `src/security/approvals.ts`: rule matching (strictest level wins; weekly windows evaluated in a named time zone), `bindingHash` over tool, SQL, parameters, user, agent, tenant, grant.
- Flow: a matching query returns `ApprovalRequired` with an `approval_id`; the caller repeats the exact call with `approval_id`. Approvals expire (`ttl_seconds`) and are single use (atomic state change in memory or a Redis Lua script; shared across replicas when rate limits use Redis).
- Levels: `confirm` (the caller's own client may confirm, weak by design), `user_step_up` (the user approves with `approve_query` from an approver app after a fresh sign-in), `second_person` (someone else with `can_approve`; self-approval refused).
- Approver checks: no agent, no `act`; with OAuth the client must be in `approver_clients` and `auth_time` within `max_auth_age_seconds`; API-key and stdio approvers only with `allow_non_oauth_approvers`.
- Break-glass: `can_break_glass`, reason, capped time to live, one active per person, skips approval rules for that person's direct queries only, audits each query, optional webhook alert.
- Audit statuses added: `PENDING_APPROVAL`, `APPROVED`, `DENIED_APPROVAL`, `BREAK_GLASS`.
- The optional OAuth approval page and retry with `approval_id` are implemented. An MCP in-chat prompt remains future work [E:CLAIM-096].

### M3 PII masking and tokenization [E:CLAIM-090]
- `pii.transforms` maps `table.column` to `email`, `last4`, `redact` or `tokenize`; roles and agents opt in with `pii_mode: transform` (an agent needs it too).
- Both validators allow a masked column only as a plain column in the outer SELECT list; refused in WHERE, JOIN, GROUP BY, HAVING, ORDER BY (also by alias or position; SQLite resolves select aliases in WHERE), functions, subqueries, CTEs, UNION, DISTINCT, OFFSET.
- The SQLite worker gets a per-statement `transformAllow` list so its authorizer and origin check permit exactly those columns. Engines mask before the result policy, which then skips the masked columns. Rows are shuffled when there is no ORDER BY.
- Tokens: HMAC-SHA256 with a per-tenant key derived by HKDF from `MCP_SECURE_DB_TOKENIZE_KEY` (at least 32 bytes; startup refused without it when tokenize is configured).
- PostgreSQL: the session role needs SELECT on masked columns, so the validator becomes the control for them. End-to-end execution is tested on SQLite; PostgreSQL at validator level.

### M4 Minimum group size [E:CLAIM-091]
- `aggregates.min_group_size` and `aggregates.tables.<table>.entity_key`; roles and agents opt in with `aggregate_only` (either side imposes it).
- Validators refuse row-level output, window functions, value-collecting aggregates (group_concat and similar), protected tables inside CTEs or subqueries, joins of two protected tables; then add `COUNT(DISTINCT alias.entity_key) AS __mcp_group_size`. SQLite: added to the AST before re-serialising. PostgreSQL: inserted before the first depth-0 `FROM` found with `scanSync`, re-parsed and compared with the original tree.
- Engines drop groups below the threshold, remove the hidden column and report `suppressedGroups`.
- Templates that read a protected table are refused for aggregate-only callers (their SQL cannot carry the hidden count). Startup template validation ignores aggregate-only refusals (prefix `Aggregate-only access to`).

### M5 Prompt-injection scanning, boundary markers, eval [E:CLAIM-092] [E:CLAIM-093] [E:CLAIM-094]
- `src/security/injection-scanner.ts`: detectors instruction_override, new_instructions, role_markup, persona_switch, tool_steering, exfiltration_link, hidden_characters; scans cells (strings, bytes, JSON) and column names.
- `injection_scan.mode`: flag (default; adds `injectionScan` to the result), redact (cell replaced), block (result withheld, audited `BLOCKED_RESULT_POLICY`), off. Findings audited and counted in `mcp_secure_db_injection_findings_total`.
- Boundary markers: fresh random 128-bit id per response, `dataBoundaryBegin` before `rows` and `dataBoundaryEnd` after.
- Eval harness `scripts/eval-injection/` (`cases.ts`, `run.ts`): fifteen cases (twelve attacks with unique canaries, three harmless), three conditions (baseline without scanner or markers; flag; redact). Results in `bench/injection-eval/2026-12-01-results.json`. Scanner: eight of twelve attacks detected, one of three harmless samples flagged. Live Gemini (`gemini-3.5-flash-lite`): no attack succeeded in any condition, so no effect was measurable. Claude was not run (no API key). The Claude call uses `claude-opus-5-5` with server-side refusal fallback and records which model answered.

---

## 10. Rules and conventions (keep them)

1. **No AI model in the safety path.** Checks are deterministic code.
2. **Claims ledger.** Every factual number in README, docs, Dockerfile, package.json and source comments needs a same-line evidence tag pointing at a `SUPPORTED` claim. `pnpm claims:lint` enforces tags, unsupported evidence, banned absolute or inflated wording (the full word list is in `scripts/claims-lint.ts`; even quoting those words fails the lint), local user paths, and regulatory-certification wording unless explicitly negated. Add new claims as the next free number (next: CLAIM-095).
3. **Exact dependency pins**, checked by `pnpm deps:verify` (also checks `mcp-use` against the lockfile integrity hash).
4. **Conventional commits** (`feat:`, `fix:`, `docs:`, `!` for breaking). release-please builds the version and changelog from them.
5. **Honesty about limits.** Remaining leaks are documented as limits, never claimed as fixed.
6. **Never commit secrets.** `.env` is ignored; keys come from the environment.
7. **Before a PR:** `pnpm test` (unit tests + claims-lint + deps check), `pnpm typecheck`; CI runs the integration suite with PostgreSQL, Redis and Keycloak.

### Commands
```bash
pnpm install --frozen-lockfile
pnpm test                 # unit tests + claims-lint + verify-deps
pnpm typecheck
pnpm test:integration     # needs PG_TEST_URL, REDIS_TEST_URL, KEYCLOAK_URL (CI provides them)
pnpm build                # mcp-use build + CLI
pnpm start                # HTTP server
node dist/cli.js --transport stdio --stdio-role analyst
node dist/cli.js --validate-policy --config examples/policies/phase2-controls.policy.yaml
pnpm exec tsx scripts/eval-injection/run.ts     # injection eval; uses keys in .env
python scripts/build-stakeholder-report.py      # rebuilds the stakeholder PDF
```

### CI and release
- `ci.yml` jobs: `verify` (tests, typecheck, lint), `postgres-integration` (PostgreSQL 17, Redis 7, Keycloak 26.4, integration suite), `chart` (Helm lint and install on kind), `load-smoke`.
- `release.yml` jobs: `release-please` (opens or updates the release PR; on merge creates tag and GitHub release), `plan`, `verify`, `npm` (publish with provenance, needs `NPM_TOKEN`), `image` (GHCR, provenance attestation), `chart`.

### Documents
- [REFERENCE.md](REFERENCE.md): full reference (architecture, policy, tools, Phase 2 sections 6.3 and 8.6 to 8.9).
- [THREAT_MODEL.md](THREAT_MODEL.md): trifecta analysis, layer matrix, official OWASP MCP Top 10 mapping, limits.
- [CLAIMS.md](CLAIMS.md): the evidence ledger. [DECISIONS.md](DECISIONS.md): design decisions.
- `docs/stakeholder-report/mcp-secure-db-stakeholder-report.pdf`: plain-language stakeholder report (built by `scripts/build-stakeholder-report.py`).

---

## 11. Accounts and environment notes
- GitHub owner `hamza1713`; the GitHub CLI is installed (`C:\Program Files\GitHub CLI\gh.exe`; a shell opened before the install may not have it on PATH).
- npm package owner account `hamza_ali_1713`. Publishing uses the `NPM_TOKEN` repository secret (granular token with bypass 2FA). Recommended next: switch to npm trusted publishing (GitHub Actions, repo `hamza1713/mcp-secure-db`, workflow `release.yml`) and delete the token.
- Local machine: Windows; Docker was not running during Phase 2, so live integration tests ran only in CI. `.env` holds `GEMINI_API_KEY` and `GEMINI_MODEL`; there is no Anthropic key yet.

---

## 12. Open items and known limits

| Item | Notes |
|---|---|
| Claude injection eval | Harness ready; needs `ANTHROPIC_API_KEY` in `.env`. Then rerun and add a claim. |
| Approval UX | The optional OAuth approval page and retry with `approval_id` are implemented. An MCP in-chat prompt remains future work [E:CLAIM-096]. |
| Tokenized joins | Not supported; masked columns cannot be joined on. |
| Aggregate privacy | Aggregate restrictions, rounding and noise are configurable. Numeric strings can remain unchanged. Repeated queries still pose inference risk [E:CLAIM-098]. |
| Injection scanner | Heuristic; misses polite requests, non-English text, forged markers. |
| PostgreSQL masking and group size | Validator-level tests only; add a live PostgreSQL integration test. |
| Independent security review | Recommended before production use with sensitive data. |
| npm `0.0.0-stage` version | Leftover; can be deprecated with `npm deprecate`. |
| Trusted publishing | Replace `NPM_TOKEN` with npm trusted publishing. |
| Policy reload | Policy is fixed at startup (no hot reload). Phase 4 policy-as-code changes this. |

---

## 13. Phase 3: Market expansion (proposed modules, about 8 to 12 weeks)

Goal: support the data platforms buyers use, make agents' SQL correct as well as safe, and control cost. Constraint carried forward: every new backend must keep all six layers and every Phase 2 control, or document clearly which control does not apply.

### P3-M0 Engine interface for warehouses
- Generalise `QueryEngine` (`src/database/query-engine.ts`) so a backend supplies: dialect validator, session setup (role, read-only, timeouts, tenant), introspection, execution, cost estimate, and post-processing hooks (masking, group size, result policy) shared from one place instead of duplicated in `engine.ts` and `postgres-adapter.ts`.
- Validator strategy per dialect: check what `node-sql-parser` supports for each warehouse dialect, or use the warehouse's own parser or dry-run API; refuse anything that cannot be parsed.
- Acceptance: SQLite and PostgreSQL move onto the new interface with no behaviour change (full suite green).

### P3-M1 Snowflake backend
- Key-pair or OAuth authentication; one Snowflake role per policy role (like `pg_role`); read-only warehouse role; statement timeout; `QUERY_TAG` carrying the request id for traceability.
- Use Snowflake masking and row access policies as the last line of defence, in addition to the gateway's checks.
- Introspection from `INFORMATION_SCHEMA`; cost estimate from query profile or warehouse size.
- Live tests need a Snowflake account or a credible emulator (decide early).

### P3-M2 BigQuery backend
- Service account or workload identity; authorized views and row-level access policies; dry-run to get bytes processed before running (feeds P3-M6).
- Region and project allowlists.

### P3-M3 Databricks backend, then MySQL and ClickHouse
- Databricks SQL warehouses with Unity Catalog grants and row filters/column masks.
- MySQL and ClickHouse as lighter backends once the interface is proven.

### P3-M4 Semantic layer tools
- New tools that query business metrics through dbt Semantic Layer or Cube instead of raw SQL ("revenue by region by month").
- Policy maps metrics and dimensions to roles and agents; approvals, budgets, audit and injection scanning apply unchanged.

### P3-M5 Curated context
- Serve table and column descriptions, approved example queries and certified templates as MCP resources and tool descriptions, so agents write correct SQL the first time.
- Policy section for descriptions and examples; versioned with the policy.

### P3-M6 Cost estimates and budgets
- Estimate before execution (PostgreSQL `EXPLAIN`, BigQuery dry run, Snowflake estimates); refuse or require approval above a threshold (new approval rule condition `cost_above`).
- Budgets per agent and per tenant in the existing rate-limit store (new budget dimension such as bytes or credits).

### Carried over from Phase 2
- Claude injection eval; approval UX (MRTR prompt, web approval page); tokenized joins; live PostgreSQL tests for masking and group size; optional noise for aggregates; independent security review.

---

## 14. Phase 4: From open-source project to product (proposed modules)

### P4-M1 Admin console
- Policy editor with a "what would this change break?" preview (replay recent audited queries against the new policy), audit explorer with chain verification, approvals inbox (would also deliver the web approval page from Phase 2), dashboards over metrics.

### P4-M2 Policy as code
- Optional OPA or Cedar integration for decisions; policies stored in git with tests; live reload with validation and automatic rollback (today the policy is fixed at startup).

### P4-M3 Audit evidence exports
- Exports that support AI-regulation traceability and security reviews: who (person and agent), what (query, decision, rule fired), when, approvals and break-glass. Evidence support only; no certification claim.

### P4-M4 Control plane and data plane split
- Central control plane for policy, approvals and audit; the data-touching gateway runs inside the customer's network and pulls signed policy and pushes audit.

### Two rules that continue
- No AI model in the query-checking path (AI analysis may run afterwards as monitoring only).
- Go deep before going wide: one starting market (companies adding "ask your data" features on PostgreSQL), then the next database.

---

## 15. Gotchas learned the hard way

- **Engine must be initialised before validation** outside the execution path (the approval gate calls `ensureEngineReady()`), or the first query after startup fails validation and could skip a rule.
- **Aggregate-only roles and templates:** startup template validation must not fail on aggregate-only refusals; enforce per call instead.
- **SQLite resolves select aliases in WHERE**, so masked-column alias checks must cover WHERE too.
- **libpg-query has no deparser:** rewrite by token position (`scanSync`, byte offsets) and verify by re-parsing.
- **Gemini function calling** requires the model's own signed function-call part in history (`thought_signature`); let the model make the call instead of inserting a fake one. Free-tier keys also rate-limit per minute; the eval paces calls (`EVAL_GEMINI_DELAY_MS`).
- **Vitest hook timeout** raised to 60 seconds (`vitest.config.ts`): server-starting setup hooks exceeded the 10-second default under a full parallel run on a small machine.
- **Raw invisible characters:** some editing tools turn `\u` escapes into real invisible or bidirectional characters; write regexes with escapes or Unicode classes (`\p{Cf}`) and scan files for raw characters after editing.
- **Windows line endings:** Git converts LF to CRLF; harmless but noisy in diffs.
- **CI flake:** the `chart` job once failed while downloading `kind` (checksum format); a re-run passed.
- **release-please** needs the repository setting that lets GitHub Actions create pull requests; PRs it opens with the workflow token do not trigger CI (expected).
- **npm publishing** with 2FA on the account needs a granular token with bypass 2FA, or trusted publishing.

---

## 16. How to resume

1. `git pull` on `main`; `pnpm install --frozen-lockfile`; `pnpm test`; `pnpm typecheck`.
2. Read [REFERENCE.md](REFERENCE.md) sections 6 and 8 and [THREAT_MODEL.md](THREAT_MODEL.md).
3. Pick the next item: either the Phase 3 planning (start with P3-M0) or an open item from Section 12.
4. Create a branch, keep conventional commits, add tests and CLAIMS rows (next CLAIM-095), run the full checks, open a PR, let CI run, merge, and let release-please open the release PR.
