-- Least-privilege database roles for the stakeholder demo.
-- The gateway logs in as mcp_gateway (NOINHERIT, no privileges of its own) and switches to
-- one of the NOLOGIN roles per query with SET LOCAL ROLE inside a read-only transaction.
-- These grants are the database's own, independent check behind the gateway's policy.
-- Demo-only password; never reuse it.

REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE TEMP ON DATABASE mcp_demo FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;

CREATE ROLE mcp_viewer NOLOGIN;
CREATE ROLE mcp_analyst NOLOGIN;
CREATE ROLE mcp_admin NOLOGIN;
CREATE ROLE mcp_gateway WITH LOGIN NOINHERIT PASSWORD 'mcp_gateway_demo_pw' CONNECTION LIMIT 30;

GRANT USAGE ON SCHEMA public TO mcp_viewer, mcp_analyst, mcp_admin, mcp_gateway;

-- Viewer: the product catalog only.
GRANT SELECT ON products TO mcp_viewer;

-- Analyst (also used by approvers): business tables, column by column.
-- Customer contact columns are granted because the policy returns them masked
-- (pii_mode: transform); employee names and emails are not granted at all.
GRANT SELECT ON tenants, customers, products, orders, order_items, invoices,
                support_tickets, web_events TO mcp_analyst;
GRANT SELECT (employee_id, tenant_id, department, job_title, hire_date, manager_id) ON employees TO mcp_analyst;
-- Pay: the gateway allows only aggregates over groups of at least five employees, after approval.
GRANT SELECT ON salaries TO mcp_analyst;

-- Admin: read everything, write nothing.
GRANT SELECT ON ALL TABLES IN SCHEMA public TO mcp_admin;

GRANT mcp_viewer, mcp_analyst, mcp_admin TO mcp_gateway;
ALTER ROLE mcp_gateway SET default_transaction_read_only = on;
ALTER ROLE mcp_gateway SET statement_timeout = '5000ms';
ALTER ROLE mcp_gateway SET idle_in_transaction_session_timeout = '10000ms';
CREATE ROLE mcp_view_owner NOLOGIN;
CREATE SCHEMA mcp_masked_mcp_analyst;
GRANT USAGE ON SCHEMA public TO mcp_view_owner;
GRANT SELECT ON customers TO mcp_view_owner;
GRANT USAGE ON SCHEMA mcp_masked_mcp_analyst TO mcp_analyst;
REVOKE SELECT ON customers FROM mcp_analyst;
DO $views$
DECLARE projection text;
BEGIN
  SELECT string_agg(CASE attname
    WHEN 'contact_name' THEN '''[REDACTED]''::text AS contact_name'
    WHEN 'contact_email' THEN 'regexp_replace(contact_email, ''^(.).*(@.*$)'', ''\1***\2'') AS contact_email'
    WHEN 'contact_phone' THEN '''***'' || right(contact_phone,4) AS contact_phone'
    ELSE quote_ident(attname) END, ', ' ORDER BY attnum) INTO projection
    FROM pg_attribute WHERE attrelid='public.customers'::regclass AND attnum>0 AND NOT attisdropped;
  EXECUTE 'CREATE VIEW mcp_masked_mcp_analyst.customers AS SELECT '||projection||' FROM public.customers';
END $views$;
ALTER VIEW mcp_masked_mcp_analyst.customers OWNER TO mcp_view_owner;
GRANT SELECT ON mcp_masked_mcp_analyst.customers TO mcp_analyst;
DO $registration$
DECLARE r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['mcp_viewer','mcp_analyst','mcp_admin','mcp_view_owner']
  LOOP
    EXECUTE format('COMMENT ON ROLE %I IS %L',r,'mcp-secure-db:'||current_database()||':mcp_gateway');
  END LOOP;
END $registration$;
DO $seal$
BEGIN
  PERFORM set_config('search_path','pg_catalog',true);
  EXECUTE format('COMMENT ON VIEW mcp_masked_mcp_analyst.customers IS %L',
    'mcp-view:'||md5(pg_get_viewdef('mcp_masked_mcp_analyst.customers'::regclass)));
END $seal$;
