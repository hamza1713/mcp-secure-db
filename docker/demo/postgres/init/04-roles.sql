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
