# mcp-secure-db: Project Report

> **Historical snapshot.** This document describes a previous revision. Its measurements, release status, estimates and roadmap are historical. For this branch use [the evidence ledger](../docs/CLAIMS.md), the current README and fresh test results.

- **Prepared for:** the project owner
- **Date:** 1 December 2026
- **Version covered:** v1.0.0 (`main` at `09221fb`, plus the unmerged docs commit `46e99d8` on branch `docs/handoff-and-stakeholder-report`)
- **Method:** every statement below was checked against the code, git history, CI configuration, GitHub/npm state and a local run of the checks on 1 December 2026. Anything that could not be verified is marked `[ASSUMPTION]` or "unverified".

---

## 1. Executive Summary

`mcp-secure-db` is an open-source (MIT) TypeScript server that lets AI agents (Claude, Cursor, Gemini and any other Model Context Protocol client) run **read-only analytical SQL** against SQLite or PostgreSQL without trusting the agent. Every query passes six independent, deterministic safety layers (role check, AST-based SQL validation, engine hardening, a killable worker sandbox, result/PII checks, and budgets with a hash-chained audit log), and no AI model sits in the safety path. Version 1.0.0 was released on 1 December 2026 to GitHub, npm, GHCR (container image) and a Helm chart, with CI covering unit, live PostgreSQL/Redis/Keycloak integration, Helm and load-smoke tests. Technically it is a mature, well-tested **self-hosted open-source component**; commercially it is **not yet a product** (no hosted offering, billing, landing page, admin UI, legal documents, or independent security review).

---

## 2. Problem & Solution

**Problem.** Teams want AI agents to answer questions from company data ("ask your data"). Through MCP, an agent becomes a caller that can run SQL, but the agent is steered by text it does not control: a user prompt, a document, or a row in the database can carry a prompt injection. Common shortcuts fail: a system prompt saying "only SELECT" is advisory; an LLM judge can itself be injected and adds cost; regex blocklists miss aliases, CTEs and comments; a single validator fails open when its parser and the database disagree (source: `README.md`, `docs/DECISIONS.md` D1 to D3).

**Who has it** (target users stated in `README.md` "Who it's for"):
- Product/data teams adding an "ask your data" agent who need it read-only and role-aware.
- Platform engineers deciding how to expose a database over MCP.
- Security reviewers who need each control, its evidence and its limits written down.
- `[ASSUMPTION]` Commercially, the most likely buyers are SaaS companies on PostgreSQL embedding agent analytics for their own customers (multi-tenant), and regulated mid-size companies that need audit trails and human approval for AI data access. `docs/PROJECT_HANDOFF.md` section 14 names "companies adding ask-your-data features on PostgreSQL" as the intended starting market.

**How it solves it.** Security is enforced in code at six layers, any of which can refuse a query on its own:

| Layer | Mechanism | Main files |
|---|---|---|
| 1. Role check | Default-deny RBAC on the MCP wire; tools/resources/prompts filtered per role; API keys, OAuth/OIDC JWTs, or a trusted stdio role | `src/security/rbac.ts`, `src/security/oauth-provider.ts`, `src/server.ts` |
| 2. SQL validator | Lexical scanner + AST allowlists (tables, columns, functions); LIMIT injected/clamped. SQLite via `node-sql-parser`, PostgreSQL via the official parser (`libpg-query`, WASM) | `src/security/validator.ts`, `src/security/pg-ast-validator.ts` |
| 3. Engine hardening | SQLite authorizer + defensive/read-only mode; PostgreSQL `BEGIN READ ONLY`, `SET LOCAL ROLE`, schema allowlist, row-level security | `src/database/sqlite-worker-code.ts`, `src/database/postgres-adapter.ts` |
| 4. Worker sandbox | SQLite runs in a worker thread terminated at a hard deadline; PostgreSQL `statement_timeout` | `src/database/engine.ts` |
| 5. Result check | PII/secret scanning of output, masking/tokenization, small-group suppression, prompt-injection scanning, untrusted-data tags and boundary markers | `src/security/result-policy.ts`, `pii-transform.ts`, `group-size.ts`, `injection-scanner.ts` |
| 6. Budgets + audit | Per-principal query/row budgets (memory or Redis, fail closed); tamper-evident hash-chained JSONL audit with a verify command | `src/security/rate-limiter.ts`, `redis-rate-limit-store.ts`, `src/database/audit.ts` |

---

## 3. What Has Been Built

Legend: ✅ Complete (implemented, tested, documented) · 🟡 Partial (works with stated gaps) · ❌ Not started

### 3.1 Core gateway

| Feature | Status | Evidence / files |
|---|---|---|
| MCP server over HTTP (`/mcp`) and stdio | ✅ | `src/server.ts` (`createSecureMcpServer`, line 290), `src/cli.ts` |
| Tools: `whoami`, `list_tables`, `describe_table`, `verify_query_safety`, `execute_analytical_sql`, `get_security_audit_log` | ✅ | `src/server.ts` lines ~1925 to 2120 |
| Resources `schema://catalog`, `policy://security-rules`; prompts `executive_analytics`, `red_team_security_audit` | ✅ | `src/server.ts` lines ~2284 to 2340 |
| Health/readiness probes `/healthz`, `/readyz`; Prometheus `/metrics` (admin or metrics token) | ✅ | `src/server.ts`, `src/observability/metrics.ts` |
| CLI: `--transport`, `--stdio-role`, `--validate-policy`, `--verify-audit`, `--version` | ✅ | `src/cli.ts` |
| Declarative `policy.yaml` (Zod schema, live schema introspection, default-deny tables) | ✅ | `src/policy/schema.ts`, `src/policy/loader.ts`, `examples/policies/*.yaml` |
| Custom roles (up to 32), rank precedence, per-role views | ✅ | `src/policy/loader.ts`, `tests/phase1-m1-custom-roles.test.ts` |
| Parameterised query templates + templates-only mode | ✅ | `src/security/template-engine.ts`, `examples/policies/postgres-templates-only.policy.yaml` |

### 3.2 Security layers

| Feature | Status | Evidence / files |
|---|---|---|
| Default-deny RBAC on tools/resources/prompts | ✅ | `src/security/rbac.ts`, `tests/rbac.test.ts` |
| API keys (SHA-256, constant-time compare, hashed or plain) | ✅ | `src/security/rbac.ts` |
| OAuth/OIDC resource server (JWKS, issuer, audience, role/tenant claims) | ✅ | `src/security/oauth-provider.ts`; live Keycloak tests `tests/integration/oauth-keycloak.test.ts` (CI only) |
| SQLite AST validator + authorizer + differential tests | ✅ | `src/security/validator.ts`, `tests/differential.test.ts`, `tests/bypass-corpus.test.ts`, `tests/fuzz.test.ts` |
| PostgreSQL validator with official parser (`libpg-query`) | ✅ | `src/security/pg-ast-validator.ts`, `tests/phase2-libpg-query.test.ts` |
| SQLite worker sandbox with hard deadline + worker pool | ✅ | `src/database/engine.ts`, `src/database/sqlite-worker-code.ts` |
| PostgreSQL adapter (pool, READ ONLY tx, `SET LOCAL ROLE`, RLS tenant isolation) | ✅ | `src/database/postgres-adapter.ts`, `docker/postgres/init/*.sql`, `tests/integration/postgres-*.test.ts` (CI only) |
| Result PII/secret scanning, `untrustedData` tag | ✅ | `src/security/result-policy.ts` |
| Rate limits: memory and shared Redis store, fail closed | ✅ | `src/security/rate-limiter.ts`, `src/security/redis-rate-limit-store.ts`, `tests/integration/redis-rate-limit.test.ts` |
| Hash-chained audit log, rotation, redaction, `--verify-audit` | ✅ | `src/database/audit.ts`, `tests/audit.test.ts` |
| Multi-tenant isolation (tenant claim + PostgreSQL RLS) | ✅ | `tests/phase3-multi-tenant-rls.test.ts`, `tests/integration/postgres-rls.test.ts` |

### 3.3 Roadmap Phase 2 ("features buyers ask for", merged in PR #8)

| Feature | Status | Evidence / files |
|---|---|---|
| Identity resolved once per call; `role~agent` grant keys | ✅ | `src/security/identity.ts`, `tests/phase2-m0-identity-grants.test.ts` |
| Agents as separate identities (from `act`/`azp`/`client_id`), unknown agents denied | ✅ | `src/security/agent-identity.ts`, `tests/phase2-m1-agent-identity.test.ts`, `tests/integration/oauth-token-exchange.test.ts` |
| Approval workflow | Partial | The optional OAuth approval page and retry with `approval_id` are implemented. An MCP in-chat prompt remains future work [E:CLAIM-096]. |
| PII masking (email, last4, redact) and HMAC tokenization | 🟡 | `src/security/pii-transform.ts`, `tests/phase2-m3-pii-masking.test.ts`. End-to-end on SQLite; **PostgreSQL tested at validator level only**; tokenized columns cannot be joined on |
| Minimum group size (aggregate-only roles) | 🟡 | `src/security/group-size.ts`, `tests/phase2-m4-group-size.test.ts`. Does not stop differencing attacks or MIN/MAX on single members; PostgreSQL validator-level tests only |
| Prompt-injection scanning of returned data + boundary markers | 🟡 | `src/security/injection-scanner.ts`, `tests/phase2-m5-injection.test.ts`. Heuristic: the eval detected 8 of 12 attack samples and flagged 1 of 3 harmless samples (`bench/injection-eval/2026-12-01-results.json`) |
| Injection eval harness (Gemini + Claude) | 🟡 | `scripts/eval-injection/`. Gemini run done; **Claude run never executed** (no `ANTHROPIC_API_KEY`) |

### 3.4 Operations and delivery

| Feature | Status | Evidence / files |
|---|---|---|
| CI: tests, typecheck, claims-lint, deps pinning, `pnpm audit`, npm pack smoke test | ✅ | `.github/workflows/ci.yml` (`verify` job) |
| CI: live PostgreSQL 17 + Redis 7 + Keycloak 26.4 integration suite | ✅ | `.github/workflows/ci.yml` (`postgres-integration`) |
| CI: Helm lint + install on kind; k6 load smoke | ✅ | `.github/workflows/ci.yml` (`chart`, `load-smoke`), `ct.yaml` |
| Release pipeline: release-please, npm (provenance), GHCR image, Helm chart | ✅ | `.github/workflows/release.yml`, `docs/RELEASING.md`; v1.0.0 is npm `latest` (verified with `npm view`) |
| Dockerfile (multi-stage, non-root UID 1001) | ✅ | `Dockerfile` |
| Helm chart (HPA, PDB, NetworkPolicy, ServiceMonitor, multi-replica guard) | ✅ | `charts/mcp-secure-db/` |
| OpenTelemetry traces + audit log export | ✅ | `src/observability/telemetry.ts` |
| Graceful shutdown with draining | ✅ | `src/lifecycle/shutdown.ts` |
| k6 load tests and published results | ✅ | `load/`, `bench/load/`, `docs/LOAD_TESTING.md` (single laptop only) |
| Claims ledger + linter (every number has evidence) | ✅ | `docs/CLAIMS.md` (94 entries), `scripts/claims-lint.ts` |

### 3.5 Product / commercial layer

| Feature | Status | Notes |
|---|---|---|
| Admin console (policy editor, audit explorer, approvals inbox) | ❌ | Proposed in `docs/PROJECT_HANDOFF.md` §14 (P4-M1) |
| Policy hot reload / policy-as-code (OPA/Cedar) | ❌ | Policy fixed at startup; proposed P4-M2 |
| Warehouse backends (Snowflake, BigQuery, Databricks, MySQL, ClickHouse) | ❌ | Proposed Phase 3 (P3-M1 to M3) |
| Semantic layer, curated context, cost estimates | ❌ | Proposed P3-M4 to M6 |
| Hosted/managed offering, billing, accounts | ❌ | Nothing in the repo |
| Landing page, pricing, privacy policy, terms of service | ❌ | Only `README.md`, `LICENSE`, `SECURITY.md` |

---

## 4. Technical Overview

### 4.1 Stack

| Area | Technology |
|---|---|
| Language | TypeScript 5.9.3 (strict), ES modules, ~16,300 lines in `src/` |
| Runtime | Node.js 24.12.0 or newer. CI and Docker use Node 24. |
| MCP framework | `mcp-use` 2.12.2 |
| SQL parsing | `node-sql-parser` 5.4.0 (SQLite), `libpg-query` 18.2.4 (PostgreSQL, WASM) |
| Databases | built-in `node:sqlite` (worker threads); PostgreSQL via `pg` 8.23.1 |
| Config/validation | `yaml` 2.9.1, `zod` 4.6.7, `dotenv` |
| Shared state | `@redis/client` 6.3.1 (rate limits, approvals) |
| Observability | OpenTelemetry (OTLP/HTTP traces and logs), Prometheus text metrics, NDJSON stderr logs |
| Tests | Vitest 5.0.5; integration suite against PostgreSQL 17, Redis 7, Keycloak 26.4 |
| Packaging | pnpm 10, release-please, npm with provenance, GHCR, Helm 3 |

### 4.2 Request flow

```
MCP client ──HTTP /mcp or stdio──▶ mcp-use server (src/server.ts)
  1. Identity resolved once (rbac.ts + identity.ts + agent-identity.ts) → frozen RequestIdentity, grant key "role" or "role~agent"
  2. Middleware: tools/list filtered; tools/call refused if grant lacks tool; OTel span starts
  3. Handler: agent template check → approval gate (approvals.ts) → rate budgets (user, then user+agent)
  4. Engine (engine.ts | postgres-adapter.ts): tenant check → validator (validator.ts | pg-ast-validator.ts)
     → execute (SQLite worker with authorizer + deadline | PG READ ONLY tx + SET LOCAL ROLE + RLS)
     → post-process: small-group suppression → masking/tokenization → result policy → audit (audit.ts)
  5. deliverResult (index.ts ~line 1105): injection scan + boundary markers → JSON to client
```

### 4.3 External services

| Service | Use | Required? |
|---|---|---|
| PostgreSQL | Target database when `MCP_SECURE_DB_ENGINE=postgres` | Optional (SQLite default) |
| Redis | Shared rate limits and approvals across replicas | Optional; needed for >1 replica |
| OIDC provider (Keycloak, Okta, Entra ID, Auth0) | Sign-in for HTTP transport | Optional (API keys otherwise) |
| OTLP collector | Traces + audit export | Optional |
| Webhook | Break-glass alerts (`MCP_SECURE_DB_ALERT_WEBHOOK_URL`) | Optional |
| Gemini / Anthropic APIs | Dev-only: live tester and injection eval scripts | Not used at runtime |

---

## 5. Development History

Reconstructed from `git log` (52 commits, single author, 27 Oct to 1 Dec 2026) and GitHub PRs #1 to #9.

| Date | Milestone |
|---|---|
| 27 Oct 2026 | Initial commit: MCP SQLite demo server with inspector (`6b31eaa`) |
| 31 Oct 2026 | RBAC middleware (99 tests), threat-model hardening, adversarial tests (132 passing) |
| 2 Nov 2026 | **Remediation phases 0 to 5**: claims ledger and findings register, claims linter + CI, P0 fixes (worker deadline, authorizer, allowlists, default-deny, result policy), bypass corpus, differential testing, fuzzing, benchmark, red-team, rate limiting, persistent audit, threat model |
| 4 Nov 2026 | PostgreSQL adapter graduated: real pool, least-privilege roles, dialect validation, CI container suite |
| 7 Nov 2026 | Gemini live CLI tester, seeded company DB, README architecture docs |
| 22 Nov 2026 | PostgreSQL CI fixes, MIT LICENSE |
| 26 Nov 2026 | PR #1: policy gateway, `libpg-query` validation, templates, CLI, RLS, audit chain, observability, OIDC/JWT auth, SECURITY.md |
| 30 Nov 2026 | **Roadmap Phase 1** built: PII by policy, custom roles, npm packaging, graceful shutdown, Redis rate limits, OpenTelemetry, live Keycloak tests, k6 load tests, release pipeline + Helm chart; PR #2 (concise README, OWASP MCP Top 10 mapping) merged |
| 1 Dec 2026 | PRs #3 to #7 merged (Phase 1 M0 to M4); cross-spawn advisory pinned; **Roadmap Phase 2** (agent identity, approvals, masking, group size, injection scanning) merged as PR #8; **v1.0.0 released** via PR #9; handoff guide + stakeholder PDF committed on `docs/handoff-and-stakeholder-report` (not yet merged) |

Observation: almost all functionality was written in about five weeks, with large batches landing on 2 Nov, 26 Nov, 30 Nov and 1 Dec. Phase 2's six milestones were merged as one PR rather than one per milestone.

---

## 6. Code Quality Assessment

### 6.1 Verified check results (local run, 1 December 2026, Windows 10, Node v24.12.0, pnpm 12.16.1)

| Check | Result |
|---|---|
| `pnpm run typecheck` | Pass (no errors) |
| `pnpm run build:cli` | Pass |
| Unit tests (`vitest run`) | **Pass: 35 of 35 files, 546 passed, 1 skipped (547 total)** in 140 s. The skip is the POSIX-only SIGTERM test. Many harmless `ExperimentalWarning: SQLite` lines are printed. |
| `pnpm run claims:lint` | Pass: 94 ledger entries, 49 files, 0 violations |
| `pnpm run deps:verify` | Pass: all dependencies pinned exactly; `mcp-use` lockfile integrity verified |
| `pnpm audit --audit-level=high` | No known vulnerabilities |
| Integration tests (`pnpm test:integration`) | **Not run locally** (needs PostgreSQL, Redis, Keycloak via Docker). Last CI run on `main` (merge of PR #9) passed per `gh run list` |
| `pnpm run build` (full mcp-use bundle) | Pass (`mcp-use build` + `tsc -p tsconfig.build.json`) |

### 6.2 Assessment

| Area | Rating | Notes |
|---|---|---|
| Test coverage | Strong | ~35 unit test files + 7 integration files; bypass corpus, differential, fuzz and red-team suites. **No line-coverage measurement is configured** (no coverage tool in `vitest.config.ts`), so the percentage is unknown. Tests were written by the same author alongside the code. |
| Error handling | Good | Fail-closed design throughout: unparseable SQL denied, Redis outage refuses queries, startup refuses missing grants (`assertGrantsRegistered`) or missing `TOKENIZE_KEY`. Connection failures audited. |
| Authentication | Good | Constant-time API-key comparison, JWKS-verified JWTs with exact issuer matching, demo tokens and insecure demo mode force-disabled when `NODE_ENV=production`. |
| Secrets | Good, one caveat | `.env` is gitignored and not tracked; no secrets found in tracked files. Caveat: npm publishing still uses a long-lived `NPM_TOKEN` (granular, bypass-2FA) instead of npm trusted publishing. |
| Input validation | Strong | AST allowlists, Zod-validated policy, sanitised self-reported agent metadata. |
| Performance | Historical | The projection p50 in `bench/results.json` was 0.394 ms. See the load test guide for the separate two-replica workload. |
| Technical debt | Moderate | Very large files: `src/server.ts` 2,439 lines, `validator.ts` 1,702, `pg-ast-validator.ts` 1,598. Masking/group-size post-processing duplicated between `engine.ts` and `postgres-adapter.ts`. `node:sqlite` is still experimental in Node. Two overlapping "phase" numberings in file names. No TODO/FIXME markers found in `src/`, `scripts/`, `tests/`. |
| Docs drift | Minor | `.env.example` omits five variables the code reads: `MCP_SECURE_DB_TOKENIZE_KEY`, `MCP_SECURE_DB_ALERT_WEBHOOK_URL`, `MCP_SECURE_DB_ALLOW_ARG_TOKEN`, `MCP_SECURE_DB_OAUTH_ALGORITHMS`, `MCP_SECURE_DB_REQUEST_LOG`. `docs/PROJECT_HANDOFF.md` §4 says the Helm chart lives in `deploy/`; it is actually in `charts/`. |

### 6.3 Known bugs and limits

- **No functional bugs are open** in GitHub issues (`gh issue list` returned none). Known *limits* (by design, documented in `docs/REFERENCE.md` and `docs/THREAT_MODEL.md`): an injected agent can still read whatever its role allows; inference across allowed columns; group-size thresholds do not stop differencing or MIN/MAX; injection scanner is heuristic (misses polite or non-English instructions).
- **CI run on release PR #9 failed** with "workflow file issue" (run `46657463116`); the post-merge CI and Release runs on `main` succeeded. Likely cause `[ASSUMPTION]`: PRs opened by release-please with the workflow token do not trigger normal CI, as noted in `docs/PROJECT_HANDOFF.md` §15.
- One test (`tests/phase1-m1-shutdown.test.ts` line 142, CLI SIGTERM) is skipped on Windows by design.
- npm still lists a leftover `0.0.0-stage` version.

---

## 7. Production Readiness

**Readiness is unscored.** No independent production sign-off or commercial validation is recorded here.

Justification: the engineering foundation (layered controls, tests, CI/CD, packaging, observability, Helm, release automation) is unusually complete for a five-week project. What is missing is what a security product needs before handling sensitive data at a customer (independent review, operational proof at realistic scale, backups/retention guidance) and everything needed to sell it.

| Area | Status | Gap | Effort |
|---|---|---|---|
| Hosting / deployment | ✅ Docker image, Helm chart (HPA, PDB, NetworkPolicy), docker-compose | No reference deployment on a real cloud; no Terraform | M (3–5 days) |
| CI/CD | ✅ CI with 4 jobs; release-please → npm, GHCR, Helm | Switch npm to trusted publishing; fix release-PR CI trigger | S (0.5–1 day) |
| Monitoring & logging | ✅ Prometheus metrics, ServiceMonitor, OTel traces, NDJSON logs | No ready-made Grafana dashboards or alert rules | S–M (2–3 days) |
| Backups | 🟡 Audit log persisted to a PVC (optional) and exportable via OTel | No documented retention/backup procedure for the audit log; no off-host immutable sink by default | S–M (2 days) |
| Scalability | 🟡 Stateless replicas + Redis; load-tested to 200 req/s on 2 replicas | Measured on one laptop only; not re-measured after perf fix | M (3 days) |
| Security hardening | 🟡 Defence in depth, pinned deps, `pnpm audit`, SECURITY.md, threat model | **No independent third-party security review** (OQ-006); PostgreSQL masking/group-size not live-tested; Claude injection eval not run | L (2–6 weeks incl. external review) |
| Legal | ❌ MIT license only | No privacy policy, ToS, DPA, or data-handling statement (needed if offered as a service) | M (needs counsel) |
| Documentation | ✅ README, REFERENCE, THREAT_MODEL, DECISIONS, CLAIMS, IdP setup, load testing, releasing | `.env.example` missing 5 variables; handoff doc path error; handoff branch unmerged | S (0.5 day) |

---

## 8. Go-to-Market Readiness

| Item | Status | What is needed |
|---|---|---|
| Distribution | ✅ npm, GHCR, Helm, GitHub release | Submit to MCP registries/directories `[ASSUMPTION: listing helps discovery]` |
| Onboarding | 🟡 Quick start, example policies, showcase script, Claude Desktop config | A 5-minute "connect your PostgreSQL" guide; a policy generator from live schema; a hosted demo |
| Landing page | ❌ README only | A one-page site with problem, demo video, comparison, CTA |
| Pricing model | ❌ None | `[ASSUMPTION]` Open-core: free MIT gateway; paid admin console, approvals UI, warehouse connectors, SSO/audit exports, support SLA |
| Payments / billing | ❌ None | Only relevant once a paid tier or hosted service exists (Stripe or marketplace listing) |
| Support | 🟡 GitHub issues + private vulnerability reporting | Support channel, response SLAs for paying users |
| Analytics | ❌ None (and deliberately no telemetry phone-home) | Track adoption via npm/GHCR downloads and GitHub stars; opt-in usage telemetry only if a paid tier needs it |
| Trust signals | 🟡 Claims ledger, OWASP mapping, threat model | Independent security audit report; design-partner case study |

---

## 9. Market Positioning

### 9.1 Alternatives (all **market assumptions** unless marked; feature details not verified in this session)

| Alternative | Type |
|---|---|
| Vendor/community database MCP servers (e.g. Anthropic's archived reference PostgreSQL server, AWS Labs PostgreSQL MCP server, Supabase/Neon MCP servers, Bytebase DBHub) | Free connectors; typically read-only flags or keyword checks. The archived Anthropic server and the AWS Labs denylist gap are cited in `docs/PROJECT_HANDOFF.md` §1 (code-based reference; external facts not re-verified) |
| Google MCP Toolbox for Databases | Free, config-driven tools over many databases `[ASSUMPTION]` |
| Warehouse-native MCP/AI features (Snowflake, Databricks, BigQuery) | Governed inside each platform `[ASSUMPTION]` |
| Data-access security platforms (Immuta, Satori, Cyral, Teleport, Formal) | Commercial data-access proxies/governance, some adding AI-agent controls `[ASSUMPTION]` |
| AI security gateways (prompt-injection/guardrail vendors) | LLM-level filtering rather than SQL-level enforcement `[ASSUMPTION]` |

### 9.2 Where it stands out (based on the code)

- Six independent, deterministic layers with no LLM in the safety path; dialect-correct parsing (official PostgreSQL parser).
- Agents treated as separate identities from verified OAuth claims, with intersection of user and agent rights.
- Human approval levels and audited break-glass built into the gateway.
- PII masking/tokenization and minimum group size at query level.
- Optional hash chaining and OTLP export. The claims linter checks tags and paths. Review the supporting evidence manually.
- MIT, self-hosted, runs as stdio for desktop clients or as a Kubernetes service.

### 9.3 Where it is weaker

- Only SQLite and PostgreSQL (code-based); most enterprise analytics data sits in warehouses `[ASSUMPTION]`.
- Policies are YAML. The optional OAuth approval page and retry with `approval_id` are implemented. An MCP in-chat prompt remains future work [E:CLAIM-096].
- Single maintainer, five-week-old codebase, no independent audit (code/history-based).
- No vendor backing or commercial support (repo-based).
- Brand recognition against funded vendors `[ASSUMPTION]`.

---

## 10. Gaps & Risks (ranked by severity)

| # | Severity | Gap / risk | Type | Impact on launch |
|---|---|---|---|---|
| 1 | Critical | No independent security review of a product whose whole value is security (OQ-006) | Technical | A bypass found by a customer would be reputation-ending; blocks enterprise sales |
| 2 | Critical | No defined product: no pricing, hosted offer, landing page, legal docs | Business | Cannot sell; only OSS adoption possible |
| 3 | High | Warehouse support missing (Snowflake/BigQuery/Databricks) | Product | Limits addressable market to PostgreSQL/SQLite users |
| 4 | High | Approval UX is "retry with `approval_id`" only; no UI | Product | Human-in-the-loop is a selling point but awkward to demo |
| 5 | High | Bus factor of one; very large core files (`src/server.ts` 2,439 lines) | Technical/Business | Slows contributors and next agents; risk of regressions |
| 6 | Medium | PostgreSQL masking and group size only validator-tested | Technical | Possible gaps on the main target database |
| 7 | Medium | Load results from one laptop; not re-measured after perf fix | Technical | Capacity claims weak for buyers |
| 8 | Medium | Injection scanner heuristic (8/12 detected, 1/3 false positive); Claude eval not run | Technical | Must keep marketing honest (it is) |
| 9 | Medium | `node:sqlite` experimental; dependency on `mcp-use` single vendor | Technical | API churn risk on upgrades |
| 10 | Low | `.env.example` and handoff-doc drift; leftover npm `0.0.0-stage`; long-lived `NPM_TOKEN` | Technical | Minor onboarding friction / supply-chain hygiene |

---

## 11. Recommended Roadmap

### Must-have before launch (commercial or "production use with sensitive data")
1. Commission an independent security review/pen test; fix findings; publish a summary. (L)
2. Live PostgreSQL integration tests for masking and group size. (S–M)
3. Run the Claude injection eval and record the result as a claim. (S)
4. Merge the handoff docs branch; fix `.env.example` (5 missing variables) and the `deploy/` → `charts/` doc error. (S)
5. Switch npm to trusted publishing, delete `NPM_TOKEN`, deprecate `0.0.0-stage`. (S)
6. Decide the business model (open-core vs. hosted vs. support) and write a landing page, privacy policy and ToS accordingly. (M)
7. Re-run load tests on dedicated cloud hardware and publish sizing guidance. (M)

### Should-have soon after
1. Refactor `src/server.ts` into per-tool modules and unify engine post-processing (P3-M0 engine interface). (M–L)
2. Evaluate the additional value of an in-chat approval prompt.
3. Grafana dashboards and alert rules; audit retention/backup guide with an immutable sink. (S–M)
4. First warehouse backend (Snowflake or BigQuery, per design-partner demand). (L)
5. Policy hot reload with validation and rollback. (M)

### Nice-to-have
1. Admin console (policy editor with replay preview, audit explorer). (L)
2. Semantic-layer tools (dbt/Cube), curated context, cost estimates and budgets (P3-M4 to M6). (L)
3. OPA/Cedar policy-as-code, control-plane/data-plane split (P4). (L)
4. Differential-privacy noise for aggregates; tokenized joins. (M–L)
5. Code coverage reporting in CI. (S)
