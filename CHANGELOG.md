# Changelog

## 1.0.0 (2026-12-01)


### ⚠ BREAKING CHANGES

* **rate-limit:** RateLimiter's constructor takes (limits, options) and its methods are async (acquire, recordRows, reset).
* **roles:** `UserRole` is now an open string type; `RBACManager` options accept per-role maps; tables visible only through a role's grants (a table granted to a custom role is no longer hidden as admin-only).
* **security:** admin no longer bypasses `tenant_isolation.require_tenant_id` implicitly; set `bypass_tenant_requirement: true` on roles that need cross-tenant access. Audit segments are named `audit.jsonl.seg-<seq>` instead of `audit.jsonl.1`.

### Features

* add interactive Gemini MCP CLI tester, seeded company DB suite, and complete TypeScript SDK docs ([13689b0](https://github.com/hamza1713/mcp-secure-db/commit/13689b0fc649576ce1e143676f690c137157350f))
* **auth:** wire OIDC/JWT OAuth provider; add LICENSE, SECURITY.md, stakeholder guide ([268584d](https://github.com/hamza1713/mcp-secure-db/commit/268584d848aee24532e6be3c663105bb2a06f8c1))
* graduate postgresql adapter with real pool, least-privilege roles, dialect validation, and ci container suite ([6b49b44](https://github.com/hamza1713/mcp-secure-db/commit/6b49b4425aeeccb749deec60fa8ffde43a2a6694))
* initial commit of mcp-secure-db ([6b31eaa](https://github.com/hamza1713/mcp-secure-db/commit/6b31eaa4e2e0b89841737a57c8a9098498143fb7))
* **load:** k6 load tests, PostgreSQL pool metrics, audit failed DB connections ([20429a3](https://github.com/hamza1713/mcp-secure-db/commit/20429a3655a4536dbaba81b955309c71148fb74c))
* **load:** Keycloak OAuth tests and k6 load tests (Phase 1 / M3) ([2ffefef](https://github.com/hamza1713/mcp-secure-db/commit/2ffefef1eaae482014b950772c74d1de744c37b0))
* **observability:** OpenTelemetry tool-call traces and audit export; Redis in CI and compose ([d2c1188](https://github.com/hamza1713/mcp-secure-db/commit/d2c11880892bbe3b74b5a9dea1cd987d473ed2fe))
* phase 2 agent identity, approvals, PII masking, group size, injection scanning ([21cd9e1](https://github.com/hamza1713/mcp-secure-db/commit/21cd9e1e64c1ad6be5b02030933846d9598b8925))
* phase 2 agent identity, approvals, PII masking, group size, injection scanning ([cf35449](https://github.com/hamza1713/mcp-secure-db/commit/cf35449fe33a38e0e77fc7525ac5120d55988be2))
* **phase-1:** add claims-lint self-audit gate, CI workflow, and baseline prose cleanup ([c2ea7f7](https://github.com/hamza1713/mcp-secure-db/commit/c2ea7f757d6c0ba95a50e9ec87ca9a2d98afc2e0))
* **phase-2:** implement P0 engineering fixes (worker deadline, authorizer, allowlists, default-deny, result policy) ([478cc68](https://github.com/hamza1713/mcp-secure-db/commit/478cc68ed4aaa15722bbeb0517c935061e0fb745))
* **phase-3:** add bypass corpus, differential testing, fuzzing, reproducible benchmark, and self red-team pass ([3cb3b91](https://github.com/hamza1713/mcp-secure-db/commit/3cb3b91cc687a948ae63fd305b81d8dd0cec4680))
* **phase-4:** add defense in depth, rate limiting, postgres adapter, untrusted data tags, persistent audit logging, and threat model ([62383ff](https://github.com/hamza1713/mcp-secure-db/commit/62383ff86d1f4125017831944409411163b95af6))
* **phases-1-3:** policy gateway, libpg-query validation, templates, CLI, RLS, audit chain, observability ([fac6dd2](https://github.com/hamza1713/mcp-secure-db/commit/fac6dd29ba37ce5b6451d4668271a509ba90ba62))
* **rate-limit:** shared Redis rate-limit store with fail-closed behaviour ([af38136](https://github.com/hamza1713/mcp-secure-db/commit/af38136adfc247046bc379750edbb69247d172e7))
* **rbac:** add HybridHTTPAuthMiddleware and on_request resource RBAC with 99 passing tests ([fab5abe](https://github.com/hamza1713/mcp-secure-db/commit/fab5abe5bd4e3e98d003cb51b5588e318d233f8d))
* **release:** release pipeline, Helm chart, gateway CPU fix (Phase 1 / M4) ([cfc0caa](https://github.com/hamza1713/mcp-secure-db/commit/cfc0caa1fba24ba0a420d84d99a94267dffaccf4))
* **release:** release-please, npm publish, GHCR image and Helm chart ([52b8db0](https://github.com/hamza1713/mcp-secure-db/commit/52b8db0b3bf9eb128e890f2f5169c76018541277))
* **roles:** custom policy roles, npm packaging and graceful shutdown ([5a2f2ce](https://github.com/hamza1713/mcp-secure-db/commit/5a2f2ce821c4cbe03d2784dffa48641d081f50f2))
* **ux:** add root redirect to inspector and optimize watchdog test ([c8319c9](https://github.com/hamza1713/mcp-secure-db/commit/c8319c906236436dabe8bafc83eee01443bde0ff))


### Bug Fixes

* **chart:** pass chart-testing lint ([fa2b06b](https://github.com/hamza1713/mcp-secure-db/commit/fa2b06b762db6d575636aa0d919f8312dce307c3))
* **chart:** run the gateway CLI explicitly in the Deployment ([ea7a220](https://github.com/hamza1713/mcp-secure-db/commit/ea7a22000e2fbaf15c9719f4eed684a198f2d1c0))
* **ci:** build CLI before running tests that spawn dist/cli.js ([5fbc0bb](https://github.com/hamza1713/mcp-secure-db/commit/5fbc0bb07181075bf4faff4c195823baa0b7f725))
* default local host to 127.0.0.1 for browser inspector compatibility ([4cb58fa](https://github.com/hamza1713/mcp-secure-db/commit/4cb58fae0562f7a56946154e0657a7b3001c4efd))
* **deps:** pin cross-spawn 7.1.2 for GHSA-ghv9-86vm-4v8m ([56449db](https://github.com/hamza1713/mcp-secure-db/commit/56449dbbdfd51609108fdbfd77c8787a78e74ef5))
* enable debug inspector routes and pin working inspector cdn url ([04f03e3](https://github.com/hamza1713/mcp-secure-db/commit/04f03e35dd093885154a0086a16ccfa58b58352c))
* **postgres-ci:** use ANSI HAVING syntax, skip SQLite-only scalar functions in PG differential test, add MIT LICENSE ([05c4cec](https://github.com/hamza1713/mcp-secure-db/commit/05c4cec08e0260fb84b3bbc47c429313abd08773))
* **security:** enforce allow_pii, per-role views and explicit tenant bypass; keep audit history ([2d6b3be](https://github.com/hamza1713/mcp-secure-db/commit/2d6b3becc7307caa3eafc6ec860ee7d7bced7702))


### Performance

* **gateway:** reuse one Redis client per rate-limit store; quiet per-request log in production ([5418bc9](https://github.com/hamza1713/mcp-secure-db/commit/5418bc95b73c23dfb4bab05da11f3f35e3561781))


### Documentation

* **claims:** mark live token-exchange and Redis approval claims supported ([f08b66c](https://github.com/hamza1713/mcp-secure-db/commit/f08b66c4ce079e2bcb714b4737bc78a846a0e724))
* concise README, design decisions, and official OWASP MCP Top 10 mapping ([99a0ed8](https://github.com/hamza1713/mcp-secure-db/commit/99a0ed8079bbe5319bf455f0c796e7d5d015ad7e))
* concise README, design decisions, official OWASP MCP Top 10 mapping ([f2fa335](https://github.com/hamza1713/mcp-secure-db/commit/f2fa3357635799d97dbe623a8d5522980372e4aa))
* enhance README with enterprise architecture diagrams, problem statement, and full system spec ([c83ae92](https://github.com/hamza1713/mcp-secure-db/commit/c83ae922cc911022a9978b0465dca11543a4f6eb))
* **phase-0:** create baseline claims ledger, findings register, and open questions ([455be60](https://github.com/hamza1713/mcp-secure-db/commit/455be6097ee911c2426e4bed86faebf30eb4cfce))
* **phase-5:** complete technical report, contribution brief, updated README, and final claims ledger ([3736c92](https://github.com/hamza1713/mcp-secure-db/commit/3736c92cb939d2cb7da70dba1f4da60d0c23dada))
