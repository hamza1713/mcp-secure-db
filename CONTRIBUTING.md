# Contributing to mcp-secure-db

Thanks for helping make AI agents safer around real data. Bug reports, bypass attempts, new policy examples and docs fixes are all welcome.

## Found a way around a safety layer?

Please **don't open a public issue**. Report it privately as described in [SECURITY.md](SECURITY.md). Bypass reports are the most valuable contribution this project gets.

## Set up

Requires Node.js 22.13+ and pnpm.

```bash
pnpm install --frozen-lockfile
pnpm test            # build, unit tests, claims linter, dependency pinning check
pnpm run typecheck
pnpm run showcase    # guided run of every security control
```

For PostgreSQL integration tests, start `docker/docker-compose.postgres.yml` and set `PG_TEST_URL`, then run `pnpm run test:integration`.

## Making a change

1. Look for issues labelled [`good first issue`](https://github.com/hamza1713/mcp-secure-db/labels/good%20first%20issue) or [`help wanted`](https://github.com/hamza1713/mcp-secure-db/labels/help%20wanted), or open an issue first for anything large.
2. Branch from `main` and use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `test:`); releases are generated from them.
3. **Every security change needs a test that fails without it.** Bypass and red-team cases go next to the layer they target in `tests/`.
4. **Every number or security claim in the docs needs evidence.** Add or update an entry in [docs/CLAIMS.md](docs/CLAIMS.md) and tag the line with `[E:CLAIM-NNN]`; `pnpm run claims:lint` enforces this and rejects absolute wording such as "guarantees".
5. If you change how the server responds, refresh the README demo with `pnpm run demo:svg`.
6. Open a pull request describing what changes and how you tested it.

## Design principles

- **Security in code, not prompts.** No LLM calls in the safety path.
- **Fail closed.** If a layer can't decide, the query is refused.
- **Defense in depth.** Each layer must stand on its own; don't rely on a later layer to catch what an earlier one missed.

The reasoning behind past choices is in [docs/DECISIONS.md](docs/DECISIONS.md).
