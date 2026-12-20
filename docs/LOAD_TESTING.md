# Load Testing

How the gateway behaves under sustained load, how the numbers were measured, and how to size a deployment. These are measurements from **one laptop**, not a statement of capacity on other hardware: rerun them on hardware like yours before planning capacity.

## Phase 2 reliability checks

The GitHub Actions reliability job runs a five-minute mixed workload at 20 requests per second through nginx and two gateways. It uses an independent PostgreSQL audit writer and Redis with append-only persistence. The job requires p95 below 750 ms, no dropped iterations, no HTTP failures and no wrong outcomes. Each successful result must match a stored request ID and row count [E:CLAIM-106].

After the load run, CI stops Redis, the query database and the audit writer separately. Both replicas must withhold SQL and template results, return unhealthy readiness while remaining live, then resume queries after recovery. The job compares local audit IDs and hashes with the independent writer and saves the summary and recovery log. The chart job separately sends authenticated traffic during upgrade and rollback. These synthetic checks do not establish customer capacity or long-duration reliability [E:CLAIM-106].

## Method

- **Stack** (`docker-compose.load.yml`): two gateway replicas behind nginx (round robin), PostgreSQL 17 and Redis 7. Rate limits are shared through Redis, so every request takes the Redis path. The policy is `load/policy.load.yaml` (PostgreSQL engine, pool of 10 connections per replica, limits raised so the test measures the gateway rather than the limiter).
- **Load generator**: k6 1.4.0 (`load/k6/gateway.js`), constant arrival rate, each request one `tools/call` JSON-RPC POST, spread over eight API keys acting as eight agents.
- **Scenarios**: `templates` (parameterized template tools), `adhoc` (validated ad-hoc SQL), `denials` (requests that must be refused: destructive SQL, PII columns, stacked statements, unauthorized tools), and `mixed` (70% templates, 20% ad-hoc, 10% must-refuse) [E:CLAIM-078].
- **Pass criteria**: under 1% HTTP failures, over 99% of checks passing, zero wrong outcomes (an allowed call refused or a must-refuse call allowed), and a p95 latency threshold (500 ms by default) [E:CLAIM-078].
- **Hardware**: everything, including k6 itself, ran on one laptop (Intel Core i5-5300U, 2 cores / 4 threads, 8 GiB RAM) inside a Docker Desktop VM with 4 vCPUs and about 3.7 GiB of memory. Commit `2226baa` plus the changes in this milestone. Date: 30 November 2026.

Raw summaries are in `bench/load/`.

## Results

| Scenario | Target rate | Requests | Achieved rate | p50 | p95 | HTTP failures | Wrong outcomes | Thresholds |
| :--- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| templates | 100/s | 5990 | 99.8/s | 9.9 ms | 132.6 ms | 0 | 0 | pass [E:CLAIM-078] |
| adhoc | 100/s | 5972 | 99.5/s | 9.7 ms | 137.0 ms | 0 | 0 | pass [E:CLAIM-078] |
| denials | 100/s | 5972 | 99.5/s | 5.5 ms | 41.9 ms | 0 | 0 | pass [E:CLAIM-078] |
| mixed | 100/s | 5971 | 99.3/s | 9.0 ms | 111.8 ms | 0 | 0 | pass [E:CLAIM-078] |
| mixed | 200/s | 11900 | 197.0/s | 47.8 ms | 428.8 ms | 0 | 0 | pass [E:CLAIM-078] |
| mixed | 300/s | 13894 | 225.2/s | 2794.7 ms | 3194.2 ms | 0 | 1215 | fail (saturated) [E:CLAIM-078] |
| mixed | 400/s | 15862 | 253.4/s | 3130.1 ms | 3744.9 ms | 0 | 7641 | fail (saturated) [E:CLAIM-078] |

What this shows on this hardware:

- Every scenario holds a steady load with no failures and no wrong security decisions, and the mixed workload still passes at 200 requests per second across two replicas [E:CLAIM-078].
- Refusing a request is the cheapest path (p50 5.5 ms), because unsafe SQL is rejected by the parser before it reaches the database [E:CLAIM-078].
- Past roughly 225 requests per second the stack saturates. The "wrong outcomes" there are allowed calls that failed with *no PostgreSQL connection available* while queued work timed out; no unsafe call was ever allowed. Each such failure is audited (`ruleFired: db_connection_unavailable`) and counted in `mcp_secure_db_db_connection_failures_total` [E:CLAIM-079].

## Where the limit is

During a 300 requests-per-second run each gateway container used about one full CPU core and PostgreSQL most of another, on a VM that also ran k6, nginx and Redis.

- **The gateway is CPU-bound per replica.** Node.js runs request handling on one thread per process, so one replica uses about one core. Add replicas to add capacity.
- **A bigger connection pool does not help when CPU is the limit.** Raising the pool from 10 to 20 connections per replica made throughput *worse* at 300 and 400 requests per second (raw results in `bench/load/*-pool20.json`), because more concurrent queries contended for the same CPUs.
- **CPU profiling found and fixed a client leak.** Under load the Redis rate-limit store kept creating new Redis clients instead of reusing one; it now keeps a single client per store, and a live Redis test checks that. The MCP library's per-request console line is now off by default when `NODE_ENV=production` (`MCP_SECURE_DB_REQUEST_LOG=true|false` overrides it). The throughput effect of these changes has not been re-measured on a quiet host, so the results above still describe the earlier build.

### Profiling the gateway

```bash
docker compose -f docker-compose.load.yml -f load/docker-compose.profile.yml up --build -d --wait
# run a k6 scenario (see below), then stop gateway-a so it writes its profile:
docker compose -f docker-compose.load.yml -f load/docker-compose.profile.yml stop gateway-a
node scripts/summarize-cpuprofile.mjs bench/profiles/<file>.cpuprofile --top 25
```

To compare two builds fairly, build each as an image and run them back to back with `load/docker-compose.ab.yml` (`GATEWAY_IMAGE=<tag>`), so both see the same background load on the host.

## Sizing guidance

1. **Replicas:** plan capacity per replica core, measured on your own hardware with `SCENARIO=mixed`. Give each replica at least one dedicated core.
2. **Connection pool:** keep `engine.max_connections` modest (the default of 10 per replica worked best here) and make sure `replicas × max_connections` stays well below PostgreSQL's `max_connections`, leaving room for other clients.
3. **Watch these metrics:**
   - `mcp_secure_db_pg_pool_connections{state="waiting"}` above zero for long periods means queries are queueing for connections;
   - `mcp_secure_db_db_connection_failures_total` increasing means requests are failing for lack of a connection;
   - gateway CPU near one full core per replica means it is time to add replicas.
4. **Shared rate limits:** with more than one replica, use the Redis store so limits hold across replicas (see README section 8.4).

## Running it yourself

```bash
docker compose -f docker-compose.load.yml up --build -d --wait

# Quick check (also runs in CI)
docker compose -f docker-compose.load.yml --profile k6 run --rm k6 run -e SCENARIO=smoke /scripts/gateway.js

# A full scenario, saving a summary
docker compose -f docker-compose.load.yml --profile k6 run --rm k6 run \
  -e SCENARIO=mixed -e RATE=200 -e DURATION=60s \
  -e RESULT_FILE=/results/my-run.json /scripts/gateway.js

docker compose -f docker-compose.load.yml down -v
```

Settings: `SCENARIO`, `RATE` (requests per second), `DURATION`, `P95_MS`, `API_KEYS`, `RESULT_FILE`, and `DEBUG_FAILURES=1` to print unexpected responses.

Lessons from building the test harness: nginx's default of 512 worker connections and keep-alive reuse of connections the gateway had already closed both produced errors under load. `load/nginx.conf` raises the connection limit and keeps upstream keep-alive shorter than the gateway's. Apply the same care to any proxy in front of the gateway.
