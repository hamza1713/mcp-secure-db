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
| 13 | Any-LLM agent | `pnpm agent --provider <yours> --user alice "Monthly revenue since 2026-06-01?"` | Correct numbers, via the certified template |

## Results, 2 December 2026 (Windows, Docker 29)

- 1-5: passed. Every `demo:smoke` check and every `demo:clients` session passed, the audit chain verified, and `pnpm test` passed.
- 13: passed with local Ollama `llama3.2` (3B) through `--provider openai`. The monthly figures matched a direct database query to the cent. On a harder pay question, the same model invented a column name; the gateway returned a structured refusal and no data.
- 6-12: not run here. Restarting Claude Desktop would have ended the session doing the testing. To be done by a person before the demo.
- Found while testing: with the CPU saturated by local model inference, one call failed with HTTP 500 `server_error` from the sign-in layer after about 8 seconds. The gateway failed closed and returned no data, but the error does not say that the identity provider was slow. Follow-up: report identity-provider failures as a clear 503. The reference agent now turns such failures into a tool error instead of stopping.
