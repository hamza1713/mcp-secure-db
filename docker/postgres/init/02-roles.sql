-- PostgreSQL Role Provisioning and Column-Level Least Privilege for mcp-secure-db
-- Enforces true database-level least privilege matching MCP security context roles

-- Revoke default public schema and temporary object permissions
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE TEMP ON DATABASE mcp_analytics FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;

-- Create application roles if they do not exist
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mcp_viewer') THEN
    CREATE ROLE mcp_viewer NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mcp_analyst') THEN
    CREATE ROLE mcp_analyst NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mcp_admin') THEN
    CREATE ROLE mcp_admin NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mcp_gateway') THEN
    CREATE ROLE mcp_gateway WITH LOGIN NOINHERIT PASSWORD 'mcp_gateway_test_pw' CONNECTION LIMIT 20;
  END IF;
END $$;

-- Schema usage grants
GRANT USAGE ON SCHEMA public TO mcp_viewer, mcp_analyst, mcp_admin, mcp_gateway;

-- Role 1: mcp_viewer (metadata only, no table SELECT grants)
-- No table SELECT granted to mcp_viewer

-- Role 2: mcp_analyst (column-level least privilege on customers; excludes PII columns)
GRANT SELECT (id, name, plan, created_at) ON customers TO mcp_analyst;
GRANT SELECT ON api_usage TO mcp_analyst;
-- Restricted tables security_incidents and api_keys have NO grant to mcp_analyst

-- Role 3: mcp_admin (full read access across all analytical tables; zero write permissions)
GRANT SELECT ON customers, api_usage, security_incidents, api_keys TO mcp_admin;

-- Role 4: mcp_analyst_masked (DB-enforced masked view access; zero raw PII SELECT)
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mcp_analyst_masked') THEN
    CREATE ROLE mcp_analyst_masked NOLOGIN;
  END IF;
END $$;
CREATE SCHEMA IF NOT EXISTS mcp_masked_mcp_analyst_masked;
GRANT USAGE ON SCHEMA public, mcp_masked_mcp_analyst_masked TO mcp_analyst_masked;
CREATE OR REPLACE VIEW mcp_masked_mcp_analyst_masked.customers AS
  SELECT
    id,
    name,
    CASE WHEN billing_email IS NULL THEN NULL ELSE regexp_replace(billing_email::text, '(^.).*(@.*$)', '\1***\2') END AS billing_email,
    CASE WHEN stripe_customer_id IS NULL THEN NULL ELSE '***' || right(stripe_customer_id::text, 4) END AS stripe_customer_id,
    plan,
    created_at
  FROM public.customers;
REVOKE ALL ON public.customers FROM mcp_analyst_masked;
GRANT SELECT ON mcp_masked_mcp_analyst_masked.customers TO mcp_analyst_masked;
GRANT SELECT ON public.api_usage TO mcp_analyst_masked;

-- Role 5: mcp_gateway (connection pool identity; NOINHERIT means 0 direct privileges)
GRANT mcp_viewer, mcp_analyst, mcp_admin, mcp_analyst_masked TO mcp_gateway;
ALTER ROLE mcp_gateway SET default_transaction_read_only = on;
ALTER ROLE mcp_gateway SET statement_timeout = '3000ms';
ALTER ROLE mcp_gateway SET idle_in_transaction_session_timeout = '5000ms';
-- Dedicated readers for policies with different database grants.
CREATE ROLE mcp_support NOLOGIN;
CREATE ROLE mcp_reports NOLOGIN;
CREATE ROLE mcp_reports_admin NOLOGIN;
CREATE ROLE mcp_full NOLOGIN;
CREATE ROLE mcp_view_owner NOLOGIN;
GRANT USAGE ON SCHEMA public TO mcp_support, mcp_reports, mcp_reports_admin, mcp_full, mcp_view_owner;
GRANT SELECT (id, name, plan, created_at) ON customers TO mcp_support;
GRANT SELECT ON customers, api_usage TO mcp_full;
GRANT SELECT ON customers TO mcp_view_owner;
ALTER VIEW mcp_masked_mcp_analyst_masked.customers OWNER TO mcp_view_owner;
GRANT mcp_support, mcp_reports, mcp_reports_admin, mcp_full TO mcp_gateway;
DO $registration$
DECLARE r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['mcp_viewer','mcp_analyst','mcp_admin','mcp_analyst_masked',
    'mcp_support','mcp_reports','mcp_reports_admin','mcp_full','mcp_view_owner']
  LOOP
    EXECUTE format('COMMENT ON ROLE %I IS %L',r,'mcp-secure-db:'||current_database()||':mcp_gateway');
  END LOOP;
END $registration$;
DO $seal$
BEGIN
  PERFORM set_config('search_path','pg_catalog',true);
  EXECUTE format('COMMENT ON VIEW mcp_masked_mcp_analyst_masked.customers IS %L',
    'mcp-view:'||md5(pg_get_viewdef('mcp_masked_mcp_analyst_masked.customers'::regclass)));
END $seal$;
