-- Row-level security: every tenant-owned table shows analysts only the rows of the tenant
-- the gateway sets per transaction with set_config('app.tenant_id', $1, true), taken from
-- the caller's verified token. Admins see all tenants. Viewers see no rows of tenant data.

DO $$
DECLARE
  t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['tenants','customers','products','orders','order_items','invoices',
                           'support_tickets','employees','salaries','web_events']
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format(
      'CREATE POLICY tenant_isolation ON %I FOR SELECT TO mcp_analyst, mcp_viewer, mcp_view_owner
         USING (tenant_id = current_setting(''app.tenant_id'', true))', t);
    EXECUTE format('CREATE POLICY admin_all_tenants ON %I FOR SELECT TO mcp_admin USING (true)', t);
  END LOOP;
END $$;
