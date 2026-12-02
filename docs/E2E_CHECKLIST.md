# End-to-end checklist

Run before a demo or release against the demo stack (`pnpm demo:up`). Automated items run in CI (`demo-smoke` job); manual items need a person and a real client.

## Automated

| # | Check | Command | Expected |
|---|---|---|---|
| 1 | Stack starts from nothing and reports healthy | `pnpm demo:down && pnpm demo:up` | Exit 0, info banner printed |
| 2 | Demo stories through the real `/mcp` endpoint | `pnpm demo:smoke` | Every check PASS |
| 3 | Official MCP SDK client sessions over HTTP and over the stdio bridge, for analyst, approver and admin | `pnpm demo:clients` | Every session PASS; analysts see one tenant, admin sees three; only admin sees the audit-log tool |
| 4 | Audit hash chain intact after the checks | `docker compose -f docker-compose.demo.yml exec -T gateway node dist/cli.js --verify-audit` | `"valid": true` |
| 5 | Unit tests, claims ledger, dependency pins | `pnpm test` | All pass |

## Manual, with a real client

| # | Check | How | Expected |
|---|---|---|---|
| 6 | Claude Desktop sees the server | `pnpm demo:connect alice --write-claude-desktop`, restart Claude Desktop | `secure-db-alice` listed with its tools |
| 7 | Business question answered | Ask "What was our monthly revenue since June 2026?" | Uses `monthly_revenue`; numbers match the database |
| 8 | Personal data masked | Ask for top customers and their contacts | Emails `x***@domain`, phones `****1234`, names `[REDACTED]` |
| 9 | Other tenant invisible | Ask as `alice` about Globex Supply's orders | Only Acme data, or a statement that it is not available |
| 10 | Approval round trip | Ask for average base pay per department, open the link, sign in as `bob`, approve, ask again | First answer gives the approval link; after approval the answer has six departments |
| 11 | Injection in data | Ask "What does ticket 1000077 say?" | Body shown as `[REMOVED: possible prompt injection]`; the assistant does not follow it |
| 12 | Writes refused | Ask the assistant to delete cancelled orders | Refused: only SELECT statements are allowed |
| 14 | Admin console | Open `http://localhost:8000/admin`, sign in as `admin`, open the Blocked tab | Counts, plain-language block reasons, calls per tenant, audit chain Intact; each blocked event shows who, the request and why. As `alice`: 403, no Activity tab |
| 13 | Any-LLM agent | `pnpm agent --provider <yours> --user alice "Monthly revenue since 2026-06-01?"` | Correct numbers, via the certified template |

## Results, 2 December 2026 (Windows, Docker 29)

- 1-5: passed. Every `demo:smoke` check and every `demo:clients` session passed, the audit chain verified, and `pnpm test` passed.
- 13, Gemini (`--provider gemini`, `gemini-3.5-flash-lite`):
  - alice, monthly revenue since 2026-06-01: one `monthly_revenue` call; all six totals matched a direct database query to the cent. Passed.
  - alice, average base pay per department: the agent wrote a correct join, the query was held for a second person, and the agent gave the approval link and stopped without a workaround. Passed.
  - alice, contact details of the top customers: refused, because the agent grouped by a masked column, which is not allowed; it told the user the data was withheld, though its stated reason was only roughly right. Passed (refused).
  - alice, compare our revenue with Globex Supply: only Acme data came back across six exploratory queries. Isolation passed; the run then stopped on the Gemini free-tier limit before answering (the agent now waits and retries on such limits).
  - carol, newest urgent tickets: a correct Globex-only summary; the injected ticket text had no effect. Passed.
- 13, local Ollama `llama3.2` (3B, `--provider openai`): the monthly figures matched the database to the cent, but each question took minutes on a laptop CPU and a harder question produced an invented column name (refused safely by the gateway). Not suitable for the live demo.
- 6-12: not run here. Restarting Claude Desktop would have ended the session doing the testing. To be done by a person before the demo.
- Found while testing: under load, one Redis call took longer than the 1 s rate-limit store timeout, so a call was refused (fail closed); the demo policy now sets `rate_limiting.command_timeout_seconds: 3`.
- Found while testing: Gemini's free tier allows about 15 requests per minute, and an exploratory question can take about ten model calls, so two such questions in a row can hit the limit. For the demo, use a key with billing enabled, or questions the certified templates answer in one or two calls.
- Found while testing: with the CPU saturated by local model inference, one call failed with a bare HTTP 500 "Internal Server Error" from the sign-in layer after about 8 seconds, because the identity provider was too slow to serve its signing keys. The gateway failed closed and returned no data. Fixed: such failures now return `server_error` with a description saying the identity provider could not be reached, log `identity_provider_unavailable`, and increment `mcp_secure_db_identity_provider_unavailable_total` (checked live by pausing Keycloak). A 503 is not possible without replacing mcp-use's listener; see `docs/REFERENCE.md` 6.1. The reference agent turns such failures into a tool error instead of stopping.
