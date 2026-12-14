# HANDOFF_CONTEXT: mcp-secure-db

> **Historical snapshot.** This document describes a previous revision. Its measurements, release status, estimates and roadmap are historical. For this branch use [the evidence ledger](../docs/CLAIMS.md), the current README and fresh test results.

For an AI coding agent new to this repo. Verified against the code on 1 December 2026 (v1.0.0). Code wins over docs; if they disagree, fix the doc. Longer human-oriented handoff: `docs/PROJECT_HANDOFF.md`.

## 1. Project Purpose

`mcp-secure-db` is an MIT-licensed TypeScript MCP (Model Context Protocol) server that lets AI agents run **read-only analytical SQL** on SQLite or PostgreSQL without trusting the agent. Every call passes six deterministic layers (RBAC → AST SQL validator → engine hardening → killable worker/statement timeout → result PII/injection checks → budgets + hash-chained audit). No LLM is in the safety path. Users: teams building "ask your data" agents, platform engineers exposing DBs over MCP, security reviewers. Released as npm `mcp-secure-db`, GHCR image and Helm chart. Repo: `github.com/hamza1713/mcp-secure-db`, default branch `main`.

## 2. Tech Stack & Versions

- TypeScript 5.9.3 (strict, `module: NodeNext`, ESM `"type": "module"`).
- Use Node 24.12.0 or later and pnpm 10 as in CI.
- pnpm (CI uses v10; lockfile `pnpm-lock.yaml`; `pnpm-workspace.yaml` overrides `cross-spawn` to 7.1.2 for GHSA-ghv9-86vm-4v8m).
- Runtime deps (all exact pins): `mcp-use` 2.12.2, `node-sql-parser` 5.4.0, `libpg-query` 18.2.4 (WASM), `pg` 8.23.1, `zod` 4.6.7, `yaml` 2.9.1, `dotenv` 18.0.9, `@redis/client` 6.3.1, OpenTelemetry (`@opentelemetry/api` 1.9.1, sdk-trace-base 2.12.1, exporters 0.223.2).
- Dev: `vitest` 5.0.5, `tsx` 4.23.15, `@types/node` 22.20.5, `@google/genai` 2.32.0 and `@anthropic-ai/sdk` 1.14.0 (eval/tester scripts only).
- Infra for integration tests: PostgreSQL 17, Redis 7, Keycloak 26.4. Helm 3.16, k6 1.4.0.

## 3. Setup & Run Instructions

```bash
pnpm install --frozen-lockfile
cp .env.example .env            # then edit; never commit .env
pnpm run build                  # mcp-use build (→ .mcp-use/) + tsc CLI build (→ dist/)
pnpm test                       # build:cli + vitest + claims:lint + deps:verify
pnpm run typecheck
pnpm dev                        # mcp-use dev server (HTTP, default 127.0.0.1:8000)
pnpm start                      # mcp-use start (production HTTP)
node dist/cli.js --transport stdio --stdio-role analyst --config examples/policies/demo-saas.policy.yaml
node dist/cli.js --validate-policy --config <policy.yaml>
node dist/cli.js --verify-audit
pnpm run showcase               # guided security demo
pnpm run pg:up && pnpm test:integration && pnpm run pg:down   # needs Docker; also REDIS_TEST_URL, KEYCLOAK_URL for some suites
pnpm run bench                  # validator benchmark
```

Expected (verified 1 Dec 2026, Windows): 35 test files, 546 passed, 1 skipped (POSIX-only SIGTERM test), ~140 s; typecheck, claims-lint (94 entries, 0 violations), deps-verify, `pnpm audit` all clean; `pnpm run build` passes.

**Environment variable names** (values never in repo):
- Core: `MCP_SECURE_DB_ENGINE` (sqlite|postgres), `MCP_SECURE_DB_POLICY_PATH`, `MCP_SECURE_DB_SQLITE_PATH`, `DATABASE_URL`, `PORT`, `HOST`, `NODE_ENV`.
- Auth: `MCP_SECURE_DB_API_KEYS` (JSON list), `MCP_SECURE_DB_TOKEN`, `MCP_SECURE_DB_ALLOW_ARG_TOKEN`, `MCP_SECURE_DB_ALLOW_DEMO_TOKENS`, `MCP_SECURE_DB_INSECURE_DEMO`, `MCP_SECURE_DB_OAUTH_ISSUER`, `_OAUTH_JWKS_URL`, `_OAUTH_AUDIENCE`, `_OAUTH_RESOURCE_URL`, `_OAUTH_AUTHORIZATION_ENDPOINT`, `_OAUTH_TOKEN_ENDPOINT`, `_OAUTH_ROLE_CLAIM`, `_OAUTH_ROLE_MAP`, `_OAUTH_TENANT_CLAIM`, `_OAUTH_TRUST_SCOPES`, `_OAUTH_ALGORITHMS`.
- Limits/state: `MCP_SECURE_DB_RATE_LIMIT_STORE` (memory|redis), `MCP_SECURE_DB_REDIS_URL`, `MCP_SECURE_DB_REDIS_KEY_SECRET`.
- Audit/PII: `MCP_SECURE_DB_AUDIT_PATH`, `MCP_SECURE_DB_AUDIT_HMAC_KEY`, `MCP_SECURE_DB_AUDIT_MAX_FILES`, `MCP_SECURE_DB_TOKENIZE_KEY` (≥32 bytes; required if any `tokenize` transform), `MCP_SECURE_DB_ALERT_WEBHOOK_URL`.
- Observability: `MCP_SECURE_DB_METRICS_TOKEN`, `MCP_SECURE_DB_METRICS_PUBLIC`, `MCP_SECURE_DB_OTEL_ENABLED`, `OTEL_EXPORTER_OTLP_ENDPOINT`, `MCP_SECURE_DB_OTEL_INCLUDE_SQL`, `MCP_SECURE_DB_LOG_FORMAT`, `MCP_SECURE_DB_LOG_LEVEL`, `MCP_SECURE_DB_REQUEST_LOG`.
- Lifecycle: `MCP_SECURE_DB_SHUTDOWN_DELAY_SECONDS`, `MCP_SECURE_DB_DRAIN_TIMEOUT_SECONDS`.
- Tests/dev only: `PG_TEST_URL`, `REDIS_TEST_URL`, `KEYCLOAK_URL`, `GEMINI_API_KEY`, `GEMINI_MODEL`, `ANTHROPIC_API_KEY`, `EVAL_GEMINI_DELAY_MS`.
- Note: `.env.example` is missing `TOKENIZE_KEY`, `ALERT_WEBHOOK_URL`, `ALLOW_ARG_TOKEN`, `OAUTH_ALGORITHMS`, `REQUEST_LOG` (all `MCP_SECURE_DB_`-prefixed).

## 4. Architecture Map

```
src/
  index.ts               (2,439 lines) createSecureMcpServer (line 290): auth resolution, middleware, all tool
                         handlers (~1925-2120), approval gate (ensureEngineReady ~675), deliverResult (~1105),
                         resources/prompts (~2284+), HTTP routes /healthz /readyz /metrics
  cli.ts                 CLI entry (bin): --transport stdio|http, --stdio-role/--stdio-tenant, --validate-policy,
                         --verify-audit, --port/--host (default 127.0.0.1:8000)
  types.ts               SecurityContext, RequestIdentity, AuditLogEntry/AuditStatus, ValidationResult ...
  version.ts             Package version
  policy/schema.ts       Zod schema for policy.yaml (version 1)
  policy/loader.ts       Resolves policy → roles, derived role~agent grants, role-keyed maps, demo policy
  security/rbac.ts       RBACManager: API key / OAuth / stdio → context; tool/resource/prompt filters
  security/oauth-provider.ts  OIDC/JWT verification (JWKS, exact issuer, audience, role/tenant claims)
  security/identity.ts   RequestIdentity, grantKeyFor(role, agent) → "role" | "role~agent", per-call WeakMap cache
  security/agent-identity.ts  Agent from verified claims (act → azp → client_id), applyAgentPolicy
  security/validator.ts  SQLite validator (node-sql-parser AST), masking placement, group-size rewrite
  security/pg-ast-validator.ts  PostgreSQL validator (libpg-query); rewrite by token offsets + re-parse check
  security/policy.ts     Allowlists, demo PII columns, SQL limits
  security/result-policy.ts   Output PII/secret scan
  security/pii-transform.ts   email/last4/redact masks; HMAC-SHA256 tokenize with HKDF per tenant
  security/group-size.ts      Hidden COUNT(DISTINCT key), small-group suppression
  security/injection-scanner.ts  7 heuristic detectors, redaction, boundary markers
  security/approvals.ts  Approval rules, binding hash, memory/Redis stores, break-glass
  security/template-engine.ts  Parameterised templates compile/validate/bind
  security/rate-limiter.ts, rate-limit-store.ts, redis-rate-limit-store.ts  Budgets (Lua, Redis TIME, fail closed)
  database/query-engine.ts  QueryEngine interface + factory
  database/engine.ts     SQLite engine: worker pool, deadline kill, post-processing, audit
  database/sqlite-worker-code.ts  Worker source as a string: authorizer, origin-column PII check
  database/postgres-adapter.ts    PG engine: pool, BEGIN READ ONLY, SET LOCAL ROLE, GUCs for RLS
  database/audit.ts      Hash-chained JSONL audit, rotation (audit.jsonl.seg-<seq>), redaction, verify
  database/seed.ts       Demo schema; row-utils.ts helpers
  observability/         logger.ts (NDJSON), metrics.ts (Prometheus), telemetry.ts (OTel)
  lifecycle/shutdown.ts  Graceful drain
tests/                   Vitest unit tests (35 files); tests/integration/ (PG, Redis, Keycloak; own config);
                         tests/bypass-corpus/, tests/helpers/local-oauth.ts (local JWKS signer)
scripts/                 claims-lint.ts, verify-deps.ts, eval-injection/, security-showcase.ts,
                         gemini-live-tester.ts, seed-company-db.ts, build-stakeholder-report.py
examples/policies/       7 example policies (demo-saas, agents, phase2-controls, custom-roles, ...)
docker/                  PG init SQL (01-schema, 02-roles, 03-rls), Keycloak realm, compose for PG
charts/mcp-secure-db/    Helm chart (NOT deploy/ as docs/PROJECT_HANDOFF.md §4 says)
load/, bench/            k6 scripts + nginx; benchmark and load/eval result JSON
docs/                    REFERENCE, THREAT_MODEL, DECISIONS, CLAIMS, LOAD_TESTING, OAUTH_IDP_SETUP, RELEASING, PROJECT_HANDOFF
.github/workflows/       ci.yml (verify, postgres-integration, chart, load-smoke), release.yml
dist/, .mcp-use/, data/  Build outputs and runtime audit log (gitignored)
```

**Request flow:** transport (HTTP `/mcp` via mcp-use, or stdio) → identity resolved once (`createRequestIdentityResolver`, frozen, cached) → middleware filters `tools/list` and refuses unauthorised `tools/call`, starts OTel span → handler: agent template check → approval gate → rate budgets (user, then user+agent) → engine: tenant check → validator → execute (SQLite worker with authorizer+deadline | PG read-only tx + role + RLS) → post-process (group suppression → masking → result policy → audit) → `deliverResult` (injection scan + boundary markers) → JSON.

## 5. Key Conventions

- **No LLM in any allow/deny path.** Deterministic code only.
- **Fail closed** everywhere: unparseable SQL, unknown function/table, Redis down, missing grant at startup → deny/refuse.
- **Grant keys:** enforcement looks up permissions by grant key (`role` or `role~agent`; `~` is reserved). Audit/metrics/traces record base role (`baseRoleOf`) plus separate agent fields. Never use the self-reported model name for decisions or as a metric label.
- **Agents only narrow:** every agent capability is an intersection with the user's role; agents never get approve/break-glass rights.
- **Claims ledger:** any number or security claim in README, docs, Dockerfile, package.json or source comments needs a same-line `[E:CLAIM-NNN]` tag to a `SUPPORTED` row in `docs/CLAIMS.md`. Next free id: **CLAIM-095**. `pnpm claims:lint` bans inflated/absolute wording (list in `scripts/claims-lint.ts`; even quoting them fails), local user paths, and compliance-certification wording.
- **Exact dependency pins** only (checked by `pnpm deps:verify`).
- **Conventional commits** (`feat:`, `fix:`, `docs:`, `!` for breaking); release-please derives versions/changelog.
- **Tests:** vitest, file names `tests/<area>.test.ts`; roadmap milestones as `tests/phaseN-mK-<topic>.test.ts`. Unit config sets `MCP_SECURE_DB_ALLOW_DEMO_TOKENS=true` and a scratch audit path.
- **Errors to clients** are structured tool results (e.g. `ApprovalRequired`, `ApprovalInvalid` via `approvalError`), and every decision is audited with a status and `ruleFired`.
- **Results** always carry `untrustedData: true` + notice and boundary markers around `rows`.
- **Honesty:** known leaks are documented as limits, never claimed fixed.

## 6. Current State

**Works (tested):** everything in §4; v1.0.0 released (npm `latest` = 1.0.0); CI green on `main` after PR #9.

**Half-done / limited:**
- The optional OAuth approval page and retry with `approval_id` are implemented. An MCP in-chat prompt remains future work [E:CLAIM-096].
- PII masking and group size on PostgreSQL: validator-level tests only (`tests/phase2-m3-pii-masking.test.ts`, `tests/phase2-m4-group-size.test.ts`); no live PG integration test.
- Tokenized columns cannot be joined on. Group size does not stop differencing or MIN/MAX on one member.
- Injection scanner heuristic: 8/12 attacks detected, 1/3 harmless flagged (`bench/injection-eval/2026-12-01-results.json`). Claude eval never run (no `ANTHROPIC_API_KEY`); harness uses model `claude-opus-5-5` (`scripts/eval-injection/run.ts:36`).
- Load numbers from one laptop; not re-measured after the Redis-client/request-log fix (`docs/LOAD_TESTING.md`).

**Broken / drift:**
- CI run on release-please PR #9 failed ("workflow file issue", run 46657463116); post-merge runs passed.
- `.env.example` missing 5 env vars (see §3).
- `docs/PROJECT_HANDOFF.md` §4 says Helm chart in `deploy/`; it is `charts/mcp-secure-db/`.
- npm still has a leftover `0.0.0-stage` version.

## 7. In-Progress Work

- Current branch `docs/handoff-and-stakeholder-report` has one commit not on `main`: `46e99d8` (adds `docs/PROJECT_HANDOFF.md`, `docs/STAKEHOLDER_GUIDE.md` update, stakeholder PDF, `scripts/build-stakeholder-report.py`). No PR opened yet. Working tree otherwise clean; `reports/` and `AGENTS.md` added by this handoff.
- Other local branches `feat/phase2`, `docs/readme-decisions-owasp` are already merged (can be deleted).
- Next planned scope: Phase 3 "Market expansion", starting with P3-M0 (generalise `QueryEngine` in `src/database/query-engine.ts`). Not started.

## 8. Known Issues & Gotchas

- Two "phase" numberings: old remediation phases (`tests/phase1-hardening`, `phase2-libpg-query`, `phase3-*`) vs. roadmap phases (`phase1-mK-*`, `phase2-mK-*`). "Phase 2" today = roadmap Phase 2.
- The approval gate must call `ensureEngineReady()` before validation (`src/server.ts` ~675/702), or the first query after startup fails validation.
- Startup template validation ignores aggregate-only refusals (prefix `Aggregate-only access to`); enforced per call instead. Intentional.
- SQLite resolves SELECT aliases in WHERE, so masked-column alias checks cover WHERE.
- `libpg-query` has no deparser: rewrites insert by token offsets (`scanSync`) and verify by re-parse. Do not "simplify" to string replace.
- `sqlite-worker-code.ts` is worker source in a **string**; type errors there are not caught by tsc.
- `node:sqlite` prints `ExperimentalWarning` in every worker; harmless.
- Vitest `hookTimeout` is 60 s on purpose (server-starting hooks on slow machines).
- Some tests spawn `dist/cli.js`: run `pnpm run build:cli` first (`pnpm test` does).
- Some editors turn `\u` escapes into real invisible chars; write regexes with escapes or `\p{Cf}`.
- Windows: CRLF conversion noise; SIGTERM test skipped.
- Helm: multi-replica or HPA with memory rate-limit store is refused by the chart guard (`charts/mcp-secure-db/templates/_helpers.tpl:78`); use Redis.
- `NODE_ENV=production` force-disables demo tokens and insecure demo mode; per-request console log is off by default in production.
- release-please PRs opened by the workflow token do not trigger CI; repo setting "Allow GitHub Actions to create and approve pull requests" must stay on.
- Gemini function calling needs the model's own signed call part (`thought_signature`) in history.

## 9. Decisions Log (do not undo without reason)

Full rationale: `docs/DECISIONS.md` (D1–D12).
1. No LLM in the safety path (D1).
2. Two independent checks per query (validator + engine authorizer) kept honest by differential tests (D2).
3. AST parsing, never regex blocklists (D3).
4. Official PostgreSQL parser (`libpg-query`) for PG; `node-sql-parser` for SQLite (D4).
5. SQLite in `worker_threads` terminated at deadline (not `sql.js`, not `better-sqlite3`) (D5).
6. Read-only enforced at three levels; the server never writes to the target DB (D6).
7. RBAC on the MCP wire in one server, not one server per role (D7).
8. Tag results untrusted; injection scanning added later as an extra heuristic layer, not a guarantee (D8, Phase 2 M5).
9. Templates-only mode for high-risk deployments (D9).
10. Rate limits: memory default, Redis for replicas, fail closed (D10 superseded by Phase 1 M2).
11. Local hash-chained audit first; OTel export added (D11).
12. Docs claims treated as code via ledger + linter (D12).
13. PII access by policy (`allow_pii`), never by role name; admin tenant bypass must be explicit (`bypass_tenant_requirement`) (Phase 1 M0).
14. `UserRole` is an open string (custom roles); `RateLimiter` is async (breaking changes accepted in v1.0.0).
15. Unknown agents denied once `agents` is configured; agents read only from verified token claims.

## 10. Next Tasks (ordered)

1. **Merge the handoff branch.** Open a PR from `docs/handoff-and-stakeholder-report` (plus `reports/`, `AGENTS.md`). AC: CI green (claims-lint passes on new docs, or new docs excluded intentionally), merged to `main`.
2. **Fix doc drift.** Add the 5 missing vars to `.env.example` (commented, no values); fix `deploy/` → `charts/` in `docs/PROJECT_HANDOFF.md`. AC: every `MCP_SECURE_DB_*` read in `src/` appears in `.env.example`; `pnpm test` green.
3. **Live PostgreSQL tests for masking and group size.** Add `tests/integration/postgres-masking-groupsize.test.ts`. AC: runs in CI `postgres-integration`, covers mask/tokenize output and small-group suppression end to end; new CLAIM-095+ rows.
4. **Run the Claude injection eval.** AC: `ANTHROPIC_API_KEY` set locally (owner provides), results JSON committed under `bench/injection-eval/`, claim row added; no key committed.
5. **npm trusted publishing.** AC: `release.yml` publishes without `NPM_TOKEN`; secret deleted by owner; `0.0.0-stage` deprecated.
6. **Fix CI on release-please PRs.** AC: release PRs show a passing CI check (e.g. PAT/GitHub App token or `workflow_dispatch`), owner-approved approach.
7. **P3-M0 engine interface.** Generalise `QueryEngine`; move shared post-processing out of `engine.ts`/`postgres-adapter.ts`. AC: no behaviour change, full unit + integration suites green.
8. **Split `src/server.ts`** into per-tool modules. AC: identical tool list/behaviour; tests green; no file > ~800 lines.
9. **Approval UX** (web approval page or MCP elicitation). AC: approver can approve without hand-crafting a tool call; audited statuses unchanged.

## 11. Do Not Touch / Be Careful With

- `src/security/validator.ts`, `pg-ast-validator.ts`, `database/sqlite-worker-code.ts`: any change can open a bypass. Run `tests/bypass-corpus.test.ts`, `differential.test.ts`, `fuzz.test.ts`, `red-team-self.test.ts` and integration differential tests.
- `src/security/rbac.ts`, `oauth-provider.ts`, `identity.ts`, `agent-identity.ts`: auth. Keep constant-time compare, exact issuer match, production force-disable of demo tokens.
- `src/security/approvals.ts`: binding hash and single-use state transition (Lua in Redis) are security-critical.
- `src/database/audit.ts`: hash chain format; changing it breaks `--verify-audit` on existing logs.
- `docker/postgres/init/02-roles.sql`, `03-rls.sql`: least-privilege roles and RLS used by CI.
- `pnpm-workspace.yaml` overrides and exact pins; `scripts/verify-deps.ts` will fail on ranges.
- `.github/workflows/release.yml`, `release-please-config.json`, `.release-please-manifest.json`, version markers `# x-release-please-version` in `charts/mcp-secure-db/Chart.yaml`: publishing pipeline; a bad change ships broken releases.
- `docs/CLAIMS.md` and `scripts/claims-lint.ts`: do not weaken the linter to make docs pass.
- Never commit `.env`, `*.db`, `data/*.jsonl`, or any key. Never print secret values.
