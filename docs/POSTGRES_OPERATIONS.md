# PostgreSQL deployment and recovery

Use this procedure in a disposable database before a pilot. Keep migration, query and audit credentials separate. Only the database administrator applies SQL.

## Prepare the target

- Set the policy's connection environment variable to a restricted NOINHERIT gateway login. Use a dedicated database, roles without login, and a separate append-only audit writer. Never supply the DBA password to the gateway.
- Review every source relation and classify sensitive columns explicitly. Classification patterns are only an aid. Align the physical role of each agent and user with its database grants. Different permissions need different roles.
- For new roles let the generated script register the role. For an existing dedicated role, independently check membership, grants, objects and other applications before the DBA registers it with a role comment in the exact form `mcp-secure-db:<database>:<gateway_login>`. Never mark a shared role. This marker records an operator attestation. It cannot prove exclusive use outside PostgreSQL.
- Review inherited and public access, writable schemas, default privileges, escalation rights and direct privileges of the login. Resolve broad grants outside the gateway migration. The CLI does not manage third-party grants.

## Preview and apply

Build the CLI. Substitute your policy path in these commands. Run preview with the gateway connection. Keep the generated SQL private and inspect grants and removals [E:CLAIM-097].

```sh
pnpm run build:cli
node dist/cli.js --config policy.yaml --provision-pg-roles --out reviewed-access.sql
node dist/cli.js --config policy.yaml --verify-pg-roles
```

Verification reports drift until the DBA applies the reviewed SQL. Drain requests before applying it. Regenerate if the snapshot changed. Run verification again, then repeat preview and expect no changes. Check permitted reads and denied columns using the real gateway login.

## Tenant and masking prerequisites

The DBA must provision row policies and masking views separately. Use `docker/demo/postgres/init/04-roles.sql` and `05-rls.sql` as disposable examples. Never run fixture scripts against customer databases.

Use a dedicated non-login view owner without base table ownership or row-security bypass. Grant only projected source columns. Use the expected tenant setting and tenant equality predicate. Name the view after the unique source in `mcp_masked_<role>`. Refuse ambiguous sources. Use unqualified names in masked queries. Direct base-table reads must fail.

Inspect the view SQL, its column mapping and its actual output. Seal the approved definition under the catalog search path as shown in the fixture. The digest detects changes. It cannot assess whether the original masking expression is correct. Reverify subject and tenant isolation after any change.

## Cutover and recovery

- Configure a recent OAuth login, allowed approval clients and a verified tenant for both people. Remove `allow_non_oauth_approvers: true`. Outstanding approvals require fresh requests. Confirmations and second-person approvals have distinct rules [E:CLAIM-087].
- Set `results.max_bytes` for the serialized tool result. Configure durable Redis with identical policy, namespace and key secret across replicas. Pending charges share Redis with the counters. Preserve each old replica's private `MCP_SECURE_DB_USAGE_DIR` (default `data`) until legacy journal entries have drained.
- Drain all old instances. Wait out active usage windows before changing key formats. Prevent eviction of active Redis keys. When store continuity is uncertain, stop traffic until verified balances are restored or the active windows expire.
- Check `/readyz` on each replica. Investigate degraded access through the verification command and audit events. Restore grants through DBA review and verify again. Unknown scope blocks all PostgreSQL access.
- The CLI tracks HTTP response body writes and stdio output. A close before output triggers a refund. Once output starts, partial delivery counts. Embedded callers without a delivery scope count at handler handoff. A crash after clearing the pending entry but before output can retain a charge. A transport write cannot prove client receipt.
- Give each replica a private, persistent, writable `MCP_SECURE_DB_USAGE_DIR`. A known disconnect refund is journaled there before contacting Redis. After a restart use the same directory, namespace, key secret and Redis data. Check balances and reconciliation errors before resuming traffic. The local journal cannot recover a refund if both storage paths failed. For an ambiguous handoff, keep the debit until independent evidence resolves it or the usage window expires. Never replay SQL to settle a charge [E:CLAIM-074].
- For rollback keep traffic stopped. Restore a reviewed compatible policy, application, database grants and counters together. Repeat the access and two-tenant checks. Keep affected routes closed if the previous build cannot satisfy them.
