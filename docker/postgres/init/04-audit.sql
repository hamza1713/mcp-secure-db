-- Disposable test fixture only. Production migrations must use a separate owner.
CREATE SCHEMA IF NOT EXISTS mcp_audit;
CREATE TABLE IF NOT EXISTS mcp_audit.audit_log (
  id TEXT PRIMARY KEY,
  replica_id TEXT NOT NULL,
  seq BIGINT NOT NULL,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL,
  hash_alg TEXT NOT NULL,
  ts TIMESTAMPTZ NOT NULL,
  principal TEXT NOT NULL,
  role TEXT NOT NULL,
  agent_id TEXT,
  tenant_id TEXT,
  tool TEXT,
  status TEXT NOT NULL,
  rule_fired TEXT,
  row_count INTEGER,
  execution_time_ms DOUBLE PRECISION,
  query TEXT NOT NULL,
  reason TEXT,
  payload JSONB NOT NULL,
  UNIQUE (replica_id, seq)
);
CREATE INDEX IF NOT EXISTS audit_log_ts_idx ON mcp_audit.audit_log (ts DESC);
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'mcp_audit_writer') THEN
    CREATE ROLE mcp_audit_writer LOGIN NOINHERIT PASSWORD 'audit_fixture_only';
  END IF;
END $$;
GRANT USAGE ON SCHEMA mcp_audit TO mcp_audit_writer;
GRANT INSERT ON mcp_audit.audit_log TO mcp_audit_writer;
-- The integration test verifies only the receipt, never the payload.
GRANT SELECT (id, replica_id, entry_hash) ON mcp_audit.audit_log TO mcp_audit_writer;
