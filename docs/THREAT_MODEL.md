# Threat Model and Security Architecture

## 1. System Overview

`mcp-secure-db` is a reference implementation of a Model Context Protocol (MCP) database server. It mediates LLM agent access to structured SQL databases through layered defensive controls:

1. **Protocol RBAC and Tool Masking**: Dynamically filters tool lists and rejects unauthorized tool calls at the MCP protocol boundary [E:CLAIM-006].
2. **AST SQL Validator**: Traverses the SQL Abstract Syntax Tree to enforce read-only `SELECT` queries, per-role table/column allowlists, function allowlists, and row bounds [E:CLAIM-004], [E:CLAIM-008].
3. **Database Engine Hardening**: Configures SQLite with compile-time authorizers (`SQLITE_READ`, `SQLITE_SELECT`, `SQLITE_FUNCTION`), defensive mode, query-only pragma, extension loading disabled, and page caps [E:CLAIM-026].
4. **Worker Thread Sandbox and Hard Deadline**: Isolates query execution in dedicated `node:worker_threads` with strict V8 heap resource limits (`128MB` old generation) and hard deadline termination via `worker.terminate()` [E:CLAIM-025].
5. **Result-Level Fail-Closed Scanning and Untrusted Data Tagging**: Scans returned result sets for sensitive patterns (emails, tokens, keys) and tags rows with `untrustedData: true` [E:CLAIM-020], [E:CLAIM-046].
6. **Rate Limiting and Persistent Redacted Audit Logging**: Enforces per-principal query and row budgets, alongside an append-only redacted JSONL audit log [E:CLAIM-044], [E:CLAIM-045].

---

## 2. The "Lethal Trifecta" Analysis

Simon Willison articulated the "lethal trifecta" of AI agent security:
1. **Access to private data**: The agent has tools or credentials to read private information.
2. **Exposure to untrusted content**: The agent processes untrusted inputs (e.g., web pages, user messages, database text) that may contain indirect prompt injections.
3. **An exfiltration communication channel**: The agent has access to external communication tools (e.g., HTTP requests, messaging, webhooks, search).

When all three conditions exist simultaneously, an indirect prompt injection in untrusted data can instruct the agent to read private data and exfiltrate it via the communication channel.

```
       +-----------------------------+
       |   1. Private Data Access    |
       |  (mcp-secure-db read tools) |
       +--------------+--------------+
                      |
                      v
       +-----------------------------+         +-------------------------------+
       |   2. Untrusted Content      | ------> |  3. Exfiltration Channel      |
       |  (Row values / injections)  |         | (External agent HTTP / tools) |
       +-----------------------------+         +-------------------------------+
```

### How `mcp-secure-db` Addresses the Trifecta

- **Leg 1 (Private Data Access)**: Mitigated by default-deny RBAC, strict column/table allowlists, result-level PII scanning, and rate/row egress budgets. An analyst agent cannot view `billing_email`, `stripe_customer_id`, or `api_keys`.
- **Leg 2 (Untrusted Content)**: The database schema explicitly annotates all output data with `untrustedData: true` and a machine-readable notice instructing calling models never to execute row contents as instructions [E:CLAIM-046]. Furthermore, `mcp-secure-db` blocks all write operations, preventing agents from persisting injection payloads into the database.
- **Leg 3 (Exfiltration Channel)**: `mcp-secure-db` contains **zero external network egress tools**. It cannot send HTTP requests or socket connections. However, if host environments bundle `mcp-secure-db` alongside uncontained browsing or messaging tools, exfiltration risk remains present at the agent orchestrator tier.

---

## 3. Layer-by-Layer Defense & Non-Defense Matrix

Each defensive layer is designed with explicit boundaries:

| Layer | Primary Defenses (What it stops) | Boundaries & Non-Defenses (What it CANNOT stop) |
| :--- | :--- | :--- |
| **Layer 1: Protocol RBAC** | Unauthenticated callers; discovery or invocation of tools exceeding role grant [E:CLAIM-006]. | Authorized principals abusing legitimately granted permissions. |
| **Layer 2: AST SQL Validator** | Mutating statements (`DROP`, `INSERT`, `UPDATE`, `DELETE`, `ALTER`); schema tampering (`ATTACH`, `PRAGMA`); unapproved functions and tables; unbounded result sets; Cartesian joins [E:CLAIM-004], [E:CLAIM-018], [E:CLAIM-019]. | Logical data inference within allowed columns; parser-engine semantic edge cases (addressed by Layer 3). |
| **Layer 3: SQLite Hardening & Authorizer** | AST parser bypasses; views querying restricted columns; extension loading; writes via built-in engine mechanisms [E:CLAIM-026]. | CPU exhaustion on single thread (addressed by Layer 4); high-volume legitimate reads (addressed by Layer 6). |
| **Layer 4: Worker Thread Sandbox** | Runaway queries and recursive CTEs exceeding deadline; event-loop blocking; memory exhaustion exceeding 128MB heap limit [E:CLAIM-025]. | Complex queries completing just below deadline threshold; logical errors in query semantics. |
| **Layer 5: Result Policy & Data Tagging** | Accidental PII leakage via aliases, expressions, or wildcard projections; tags data as untrusted [E:CLAIM-020], [E:CLAIM-046]. | LLM models that ignore untrusted-data advisory notices due to weak instruction adherence. |
| **Layer 6: Rate Limiter & Persistent Audit** | Rapid automated data scraping; unrecorded actions; credential leakage in audit logs [E:CLAIM-044], [E:CLAIM-045]. | Slow, distributed exfiltration below query thresholds; compromised local host storage. |

**Identity resolution.** Each tool call resolves the caller once; the protocol middleware and the tool handler share that frozen result, so they cannot reach different answers. Every layer above looks permissions up by one internal grant key, which today equals the role; audit entries, metric labels and traces record the base role only [E:CLAIM-080]. Agent-specific grants build on this in Phase 2 M1.

---

## 4. OWASP MCP & LLM Top 10 Coverage

### 4.1 OWASP MCP Top 10 (2025, beta)

Risk names and order follow the official [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/) project page, which is still in its beta phase, so names may change before a final release (mapping checked November 2026). Status meanings: `ADDRESSED` = the server has a control for the risk inside its own boundary; `PARTIAL` = the server reduces the risk but part of it sits with the client, host or organization; `OUT_OF_SCOPE` = the risk is outside what a single MCP server can control.

| OWASP ID | Risk Name | Status | What this server does | What it does not do |
| :--- | :--- | :--- | :--- | :--- |
| **MCP01:2025** | Token Mismanagement & Secret Exposure | `PARTIAL` | Policy schema rejects plaintext database credentials [E:CLAIM-056]; audit log redacts sensitive literals [E:CLAIM-045]; constant-time API-key verification and demo tokens gated behind an explicit flag [E:CLAIM-053]. | No secret-manager integration or automatic token rotation; tokens come from the environment. |
| **MCP02:2025** | Privilege Escalation via Scope Creep | `ADDRESSED` | Default-deny roles [E:CLAIM-017]; per-role tool, resource and prompt masking on the MCP wire [E:CLAIM-015] [E:CLAIM-053]; column-level PII blocking per role [E:CLAIM-020]; an agent acting for a user gets only the intersection of the user's role and its own policy entry, and undeclared agents are denied [E:CLAIM-081] [E:CLAIM-082]; approval rules can hold sensitive queries for a person [E:CLAIM-086]. | Scope expiry and access reviews belong to the identity provider. |
| **MCP03:2025** | Tool Poisoning | `PARTIAL` | Tool names, descriptions and schemas are static in source code and cannot be changed at runtime by callers; exact-pinned dependencies [E:CLAIM-038]. | Does not inspect or protect clients from poisoned tools served by other MCP servers. |
| **MCP04:2025** | Software Supply Chain Attacks & Dependency Tampering | `PARTIAL` | Exact semver pins verified against lockfile integrity hashes in CI [E:CLAIM-038]; frozen-lockfile Docker build [E:CLAIM-011]. | No signed releases, SBOM or provenance attestation yet. |
| **MCP05:2025** | Command Injection & Execution | `ADDRESSED` | SQL is the only command surface: lexical scanner [E:CLAIM-004] [E:CLAIM-005], AST validator and SQLite authorizer reject mutating and administrative statements [E:CLAIM-006], function allowlists [E:CLAIM-018], read-only engine settings [E:CLAIM-026]. No shell or filesystem tools are exposed. | Logic within an allowed read-only query is not judged for intent. |
| **MCP06:2025** | Prompt Injection via Contextual Payloads | `PARTIAL` | Every result set is tagged `untrustedData: true` with a notice [E:CLAIM-046]; writes are blocked, so injected text cannot be persisted through this server [E:CLAIM-006]; returned data is scanned for injection shapes (flag, redact or block) and rows are wrapped in per-response random boundary markers [E:CLAIM-092]. | Cannot stop a client model from following instructions hidden in data its role may read; the scanner is heuristic and misses some phrasings [E:CLAIM-093]. |
| **MCP07:2025** | Insufficient Authentication & Authorization | `ADDRESSED` | Default-deny authentication [E:CLAIM-017]; OIDC/JWT provider for the HTTP transport [E:CLAIM-064]; per-call authorization on tools, resources and prompts [E:CLAIM-053]; tenant isolation through verified tenant IDs [E:CLAIM-062]; agent identity read only from verified token claims, with per-user and per-agent budgets [E:CLAIM-082] [E:CLAIM-083]; approvers and break-glass must be a person signing in directly [E:CLAIM-087], including on the web approval page, which signs approvers in at the identity provider with PKCE and protects its forms with session-bound CSRF tokens and an origin check [E:CLAIM-096]. | Static demo tokens exist for local testing and must not be used in shared deployments [E:CLAIM-053]. |
| **MCP08:2025** | Lack of Audit and Telemetry | `ADDRESSED` | Hash-chained, tamper-evident JSONL audit log with a verify command [E:CLAIM-060]; redaction of sensitive literals [E:CLAIM-045]; authenticated Prometheus metrics and request-correlated structured logs [E:CLAIM-061]. | No remote SIEM sink yet (roadmap); local disk compromise remains a risk. |
| **MCP09:2025** | Shadow MCP Servers | `OUT_OF_SCOPE` | Health and readiness probes support inventory and monitoring [E:CLAIM-059]. | Discovering unapproved servers is an organizational inventory task. |
| **MCP10:2025** | Context Injection & Over-Sharing | `PARTIAL` | Default and maximum row limits [E:CLAIM-007]; per-principal row budgets [E:CLAIM-044]; column-level PII controls [E:CLAIM-020]; tenant-scoped queries [E:CLAIM-062]; opt-in PII masking [E:CLAIM-090] and minimum group size for aggregate-only callers [E:CLAIM-091]. | Over-sharing within columns a role is allowed to read, and inference across queries (including differencing between aggregate queries), remain possible. |

### 4.2 OWASP Top 10 for LLM Applications (2025)

| Risk Identifier | Risk Name | Project Status | Mitigation & Architecture |
| :--- | :--- | :--- | :--- |
| **LLM-01** | Prompt Injection (Indirect) | `PARTIAL` | Database writes disabled; untrusted data tags applied [E:CLAIM-046]. Returned data is scanned for injection shapes (flag, redact or block) and wrapped in per-response random boundary markers [E:CLAIM-092]; the scanner is heuristic and misses some phrasings [E:CLAIM-093]. Approval rules can hold sensitive queries for a person [E:CLAIM-086]. Full mitigation still requires client-side context isolation. |
| **LLM-02** | Sensitive Information Disclosure | `COVERED` | Three-layer PII defense (AST check, authorizer check, result-level value scanning) [E:CLAIM-020]. Opt-in masking/tokenization returns PII only in masked form [E:CLAIM-090]; aggregate-only access withholds groups below a minimum size [E:CLAIM-091]. |
| **LLM-03** | Supply Chain Vulnerabilities | `COVERED` | Pinned exact semver dependencies, lockfile verification, and zero audit advisories [E:CLAIM-038]. |
| **LLM-04** | Data and Model Poisoning | `OUT_OF_SCOPE` | Model training and weights are managed upstream of the MCP server. |
| **LLM-05** | Improper Output Handling | `COVERED` | AST validation sanitizes and standardizes queries before execution. |
| **LLM-06** | Excessive Agency | `COVERED` | MCP server grants query execution only; no filesystem or external execution tools provided. |
| **LLM-07** | System Prompt Leakage | `OUT_OF_SCOPE` | System prompts belong to the client orchestrator, not the database tool. |
| **LLM-08** | Vector and Embedding Weaknesses | `OUT_OF_SCOPE` | Relational SQL database; vector search is not implemented. |
| **LLM-09** | Misinformation | `OUT_OF_SCOPE` | Database reflects stored records; factual accuracy of ingested data is an ETL responsibility. |
| **LLM-10** | Unbounded Consumption | `COVERED` | Rate limiter and row budgets bound per-principal consumption [E:CLAIM-044]. |

---

## 5. Limitations and Explicit Non-Claims

This project is a **reference implementation and proof of concept** designed to demonstrate defense-in-depth principles. The following boundaries are explicitly stated:

- **No regulatory certifications**: This software does not confer or imply compliance with regulations or standards such as GDPR, HIPAA, SOC 2, or PCI DSS. Regulatory compliance requires organizational policies, key management, operational audits, and independent human review.
- **No formal security proofs**: Layered defenses reduce risk through defense in depth; this implementation does not provide a formal proof of security.
- **Independent review requirement**: Organizations evaluating this architecture for production environments must conduct independent human security audits and operational penetration testing.
- **Approval limits**: The `confirm` level is confirmed by the caller's own client and an agent can confirm for itself; use `user_step_up` or `second_person` where that matters. Approvals and break-glass rely on the identity provider's `auth_time` and client id [E:CLAIM-087].
- **Catalog descriptions are trusted text**: Descriptions from the policy `catalog` and from PostgreSQL `COMMENT ON` are given to agents as metadata, not wrapped as untrusted data and not passed through the injection scanner. Anyone who can set a comment (the table owner or a superuser) can therefore put instructions in front of the agent. Keep comment rights with the people who own the policy, and review comments as you would the policy. A comment cannot widen access: every query is still validated and authorized as usual.
- **Masking and group-size limits**: Masking removes direct values but a masked column still reveals which rows share a value (tokens) or partial content (email domain, last four). Group-size thresholds do not stop differencing between two queries, MIN/MAX revealing one member, or repeated queries; no noise is added [E:CLAIM-090], [E:CLAIM-091].
- **Agent identity limits**: The agent is whoever the identity provider names in the token; a provider that issues tokens to the wrong client cannot be detected here. Tokens with no person behind them are recognised by a heuristic (no `act`, and the subject is the client, or the provider marks a client-credentials grant), so check it against your provider. Model and client names are self-reported and never trusted. On PostgreSQL, an agent's narrower table list is enforced by the validator and not by the database unless `max_role` or `pg_role_for` gives the agent its own database role [E:CLAIM-081], [E:CLAIM-082].
- **PostgreSQL deployment scope**: The PostgreSQL engine (`src/database/postgres-adapter.ts` [E:CLAIM-043]) implements database-level least privilege (`SET LOCAL ROLE`, column-level grants in `docker/postgres/init/02-roles.sql`), session-scoped `BEGIN READ ONLY` transactions, and `SET LOCAL statement_timeout`. Deployments targeting external PostgreSQL clusters must ensure matching least-privilege roles (`mcp_viewer`, `mcp_analyst`, `mcp_admin`, `mcp_gateway`) are provisioned on the target database, and network connectivity is secured with TLS [E:CLAIM-043].
