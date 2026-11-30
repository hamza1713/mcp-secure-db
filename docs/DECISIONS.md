# Design Decisions

This file records the main design choices in `mcp-secure-db`: the problem behind each one, what was chosen, what was rejected, and what it costs. It is written so a reviewer can challenge the reasoning, not just read the result.

Each entry uses the same shape: **Context → Decision → Alternatives considered → Consequences.**

---

## D1. Security lives in code, with no LLM in the safety path

**Context.** The caller is an AI agent whose behavior is steered by text it does not control. Any control that is itself an LLM can be steered the same way.

**Decision.** Every allow/deny decision is made by deterministic code: a lexical scanner, an AST validator, an engine authorizer and result checks. The validator makes no LLM call [E:CLAIM-003].

**Alternatives considered.**
- *System-prompt rules* ("only run SELECT"): advisory, and bypassed by a single successful injection.
- *LLM-as-judge on each query*: adds cost and latency per call, and the judge is itself injectable.

**Consequences.** Decisions are predictable, fast and testable. The trade-off is that the server cannot judge *intent*: a read-only query that is allowed by policy runs even if the agent was manipulated into asking it.

---

## D2. Two independent checks for every query, kept honest by differential tests

**Context.** A single validator fails open the moment its parser and the real database disagree about what a query means.

**Decision.** The SQL is checked twice by unrelated mechanisms: the AST validator before execution, and SQLite's own compile-time authorizer during execution. Both enforce the same function allowlist [E:CLAIM-018] and block mutating statements [E:CLAIM-006]. A differential test suite runs the same queries through both and fails on any security disagreement [E:CLAIM-040].

**Alternatives considered.**
- *Validator only*: simpler, but a parser blind spot becomes a bypass.
- *Engine authorizer only*: catches more at execution, but gives no early, explainable rejection for `verify_query_safety`.

**Consequences.** More code and more tests to maintain; in exchange, a bypass has to defeat two different implementations at once.

---

## D3. Parse SQL into an AST instead of matching patterns

**Context.** Dangerous SQL hides behind aliases, CTEs, subqueries, views, comments and quoting.

**Decision.** A lexical scanner first rejects comments and stacked statements outside quotes [E:CLAIM-004] [E:CLAIM-005]; the query is then parsed and its full tree is walked, including CTEs, subqueries and unions, to apply table, column and function allowlists [E:CLAIM-020].

**Alternatives considered.**
- *Regex blocklists*: easy to write, and easy to bypass with `/**/`, case tricks or a CTE.

**Consequences.** Validation depends on the parser's grammar coverage. Anything the parser cannot classify is denied (fail closed), which can reject some valid but unusual SQL.

---

## D4. Use PostgreSQL's own parser for PostgreSQL

**Context.** A general-purpose JavaScript SQL parser does not understand every PostgreSQL construct, and a gap between "what the validator thinks" and "what Postgres runs" is exactly where bypasses live.

**Decision.** PostgreSQL queries are validated with the official PostgreSQL parser and lexer compiled to WebAssembly (`libpg-query`), while SQLite keeps `node-sql-parser` [E:CLAIM-057].

**Alternatives considered.**
- *One parser for both dialects*: less code, but dialect gaps (for example `DO $$` blocks or `COPY ... TO PROGRAM`) would be judged by a parser that doesn't know them.

**Consequences.** Two validation paths to maintain, and a WASM dependency; in return the PostgreSQL validator sees the same tree PostgreSQL does.

---

## D5. Run SQLite in a worker thread and terminate it, rather than interrupt it

**Context.** SQLite calls are synchronous. On the main thread, a runaway recursive CTE blocks the whole server, and a timeout cannot fire.

**Decision.** Use the built-in `node:sqlite` inside `worker_threads`, with V8 heap limits, and call `worker.terminate()` at a hard deadline, then respawn a clean worker [E:CLAIM-025] [E:CLAIM-026].

**Alternatives considered.**

| Option | Why not |
| :--- | :--- |
| `sql.js` (the previous engine) | Runs on the calling thread and its standard wrapper does not expose SQLite's authorizer or defensive mode |
| `better-sqlite3` | Mature, but needs native builds per platform and Node ABI version |
| Same-thread execution with a timer | The timer cannot run while a synchronous call blocks the thread |

**Consequences.** Worker spawn and message-passing add latency to cold requests, and `node:sqlite` is still marked experimental in Node. Concurrency is bounded by a small worker pool [E:CLAIM-063]; heavier concurrent workloads should use PostgreSQL.

---

## D6. Read-only is enforced at three levels

**Context.** "Read-only" that depends on one check is one bug away from a write.

**Decision.** Writes are blocked by the validator, by the SQLite authorizer, and by engine settings (defensive mode, `query_only`, read-only file open) [E:CLAIM-006] [E:CLAIM-026] [E:CLAIM-055]. On PostgreSQL, every query runs in a `BEGIN READ ONLY` transaction under a least-privilege role [E:CLAIM-043].

**Alternatives considered.**
- *Trust database grants alone*: correct in a well-run database, but many teams point tools at over-privileged connection strings.

**Consequences.** The server cannot be used for writes at all, by design. Teams that need agent-driven writes need a different tool with human approval.

---

## D7. Enforce roles on the MCP wire, inside one server

**Context.** Agents discover tools through `tools/list`. Showing a tool the caller cannot use invites misuse and leaks capability.

**Decision.** MCP middleware filters `tools/list` per role and rejects unauthorized `tools/call` [E:CLAIM-015], and the same checks cover resources and prompts [E:CLAIM-053]. Unauthenticated callers see only `whoami` [E:CLAIM-017].

**Alternatives considered.**
- *One MCP server per role*: clear isolation, but multiplies deployments and configuration drift.

**Consequences.** Role logic is centralized and testable, but a bug in the middleware affects every role, which is why it is covered by dedicated RBAC tests.

---

## D8. Mark data as untrusted instead of trying to detect prompt injection

**Context.** Text stored in the database can contain instructions aimed at the model reading it. Detecting such text reliably is an open problem.

**Decision.** Every result set is tagged `untrustedData: true` with a notice telling the calling model not to treat row contents as instructions [E:CLAIM-046]. Writes are blocked, so injected text cannot be stored through this server.

**Alternatives considered.**
- *A prompt-injection classifier on results*: probabilistic, adds latency, and gives a false sense of safety.

**Consequences.** The tag helps only if the client respects it. This limit is stated plainly in the README and threat model rather than hidden.

---

## D9. Offer a templates-only mode for high-risk deployments

**Context.** Free-form SQL is flexible, but some teams only want an agent to run a fixed set of approved questions.

**Decision.** Policies can define named, parameterized query templates with typed inputs bound natively by the database driver, validated at startup for every allowed role, and can switch free-form SQL off entirely [E:CLAIM-058].

**Alternatives considered.**
- *Free-form SQL only*: maximum flexibility, maximum attack surface.

**Consequences.** Templates-only mode trades flexibility for a much smaller attack surface; both modes share the same validation.

---

## D10. Keep rate limits in process memory for now

**Context.** Bulk exfiltration can happen through many small, individually allowed queries.

**Decision.** A sliding-window limiter tracks queries and returned rows per principal, and counts failed and timed-out calls too [E:CLAIM-044] [E:CLAIM-054].

**Alternatives considered.**
- *A shared store such as Redis*: works across replicas, but adds infrastructure to a reference server.

**Consequences.** Limits reset on restart and are not shared between replicas. This is listed as a limitation, and a shared backend is the natural next step for multi-instance deployments.

---

## D11. A local, hash-chained audit log before any external sink

**Context.** A security control without a trustworthy record of what it allowed and denied is hard to review.

**Decision.** Every persisted audit entry is chained with SHA-256 or keyed HMAC-SHA256, and `--verify-audit` detects edits, deletions and reordering [E:CLAIM-060]. Sensitive literals are redacted before writing [E:CLAIM-045].

**Alternatives considered.**
- *Ship logs straight to a SIEM*: stronger against local compromise, but ties the reference implementation to one vendor.

**Consequences.** Tampering is detectable but not preventable if the host is compromised; remote forwarding is on the roadmap.

---

## D12. Treat documentation claims as code

**Context.** Security projects tend to overstate what they protect against, and READMEs drift from the code.

**Decision.** Every numeric, performance or security claim must carry an evidence tag that resolves to a supported entry in [`CLAIMS.md`](CLAIMS.md); a linter enforces this, bans inflated wording, and runs in CI [E:CLAIM-037].

**Alternatives considered.**
- *Manual review of docs*: works once, then drifts.

**Consequences.** Writing docs is slower and the language is deliberately modest. In exchange, a reader can trace every claim to a test or file.

---

## Open questions

Unresolved design questions are tracked in [`OPEN_QUESTIONS.md`](OPEN_QUESTIONS.md). Changes to any decision above should update this file in the same pull request.
