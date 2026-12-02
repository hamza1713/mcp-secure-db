-- Stakeholder demo dataset for mcp-secure-db: a multi-tenant B2B commerce platform.
-- Three tenants (Acme Retail, Globex Supply, Initech Software) share one database;
-- every tenant-owned row carries tenant_id and is isolated by row-level security (05-rls.sql).
-- Demo data only: names, emails and phone numbers are generated, and emails use example.com domains.

CREATE TABLE tenants (
  tenant_id   TEXT PRIMARY KEY,
  name        TEXT NOT NULL,
  industry    TEXT NOT NULL,
  region      TEXT NOT NULL,
  plan        TEXT NOT NULL,
  created_at  DATE NOT NULL
);
COMMENT ON TABLE tenants IS 'Client companies using the platform. Each user sees only their own tenant.';
COMMENT ON COLUMN tenants.tenant_id IS 'Tenant identifier used for isolation (for example tenant_acme).';
COMMENT ON COLUMN tenants.plan IS 'Platform subscription plan: starter, growth or enterprise.';

CREATE TABLE customers (
  customer_id    BIGINT PRIMARY KEY,
  tenant_id      TEXT NOT NULL,
  company_name   TEXT NOT NULL,
  contact_name   TEXT NOT NULL,
  contact_email  TEXT NOT NULL,
  contact_phone  TEXT NOT NULL,
  country        TEXT NOT NULL,
  segment        TEXT NOT NULL,
  signup_date    DATE NOT NULL
);
COMMENT ON TABLE customers IS 'Business customers of each tenant (the accounts that place orders).';
COMMENT ON COLUMN customers.company_name IS 'Customer company name.';
COMMENT ON COLUMN customers.contact_name IS 'Name of the customer''s main contact person (personal data).';
COMMENT ON COLUMN customers.contact_email IS 'Email address of the main contact (personal data).';
COMMENT ON COLUMN customers.contact_phone IS 'Phone number of the main contact (personal data).';
COMMENT ON COLUMN customers.segment IS 'Customer size segment: smb, mid_market or enterprise.';
COMMENT ON COLUMN customers.signup_date IS 'Date the customer first signed up.';

CREATE TABLE products (
  product_id  BIGINT PRIMARY KEY,
  tenant_id   TEXT NOT NULL,
  sku         TEXT NOT NULL,
  name        TEXT NOT NULL,
  category    TEXT NOT NULL,
  unit_price  NUMERIC(10, 2) NOT NULL,
  active      BOOLEAN NOT NULL
);
COMMENT ON TABLE products IS 'Product catalog of each tenant.';
COMMENT ON COLUMN products.unit_price IS 'Current list price in USD.';
COMMENT ON COLUMN products.active IS 'False when the product is no longer sold.';

CREATE TABLE orders (
  order_id      BIGINT PRIMARY KEY,
  tenant_id     TEXT NOT NULL,
  customer_id   BIGINT NOT NULL,
  order_date    DATE NOT NULL,
  status        TEXT NOT NULL,
  channel       TEXT NOT NULL,
  total_amount  NUMERIC(12, 2) NOT NULL
);
COMMENT ON TABLE orders IS 'Customer orders. Revenue = SUM(total_amount) of orders whose status is not cancelled.';
COMMENT ON COLUMN orders.status IS 'Order status: placed, shipped, delivered, returned or cancelled.';
COMMENT ON COLUMN orders.channel IS 'Sales channel: web, sales_rep, partner or marketplace.';
COMMENT ON COLUMN orders.total_amount IS 'Order total in USD after line discounts.';

CREATE TABLE order_items (
  order_item_id  BIGINT PRIMARY KEY,
  tenant_id      TEXT NOT NULL,
  order_id       BIGINT NOT NULL,
  product_id     BIGINT NOT NULL,
  quantity       INT NOT NULL,
  unit_price     NUMERIC(10, 2) NOT NULL,
  discount_pct   NUMERIC(5, 2) NOT NULL
);
COMMENT ON TABLE order_items IS 'Order lines: which products were sold, how many, and at what price.';
COMMENT ON COLUMN order_items.discount_pct IS 'Discount on this line, in percent (0-30).';

CREATE TABLE invoices (
  invoice_id  BIGINT PRIMARY KEY,
  tenant_id   TEXT NOT NULL,
  order_id    BIGINT NOT NULL,
  issued_on   DATE NOT NULL,
  due_on      DATE NOT NULL,
  paid_on     DATE,
  amount      NUMERIC(12, 2) NOT NULL,
  status      TEXT NOT NULL
);
COMMENT ON TABLE invoices IS 'Invoices for orders. Overdue = status is overdue (unpaid after due_on).';
COMMENT ON COLUMN invoices.status IS 'Invoice status: paid, open or overdue.';
COMMENT ON COLUMN invoices.paid_on IS 'Payment date; empty while unpaid.';

CREATE TABLE support_tickets (
  ticket_id    BIGINT PRIMARY KEY,
  tenant_id    TEXT NOT NULL,
  customer_id  BIGINT NOT NULL,
  opened_at    TIMESTAMPTZ NOT NULL,
  closed_at    TIMESTAMPTZ,
  priority     TEXT NOT NULL,
  category     TEXT NOT NULL,
  subject      TEXT NOT NULL,
  body         TEXT NOT NULL,
  csat_score   INT
);
COMMENT ON TABLE support_tickets IS 'Customer support tickets. Ticket text is written by customers and is untrusted.';
COMMENT ON COLUMN support_tickets.priority IS 'Ticket priority: low, normal, high or urgent.';
COMMENT ON COLUMN support_tickets.body IS 'Free text written by the customer (untrusted input).';
COMMENT ON COLUMN support_tickets.csat_score IS 'Customer satisfaction score 1-5 after closing; empty while open.';

CREATE TABLE employees (
  employee_id  BIGINT PRIMARY KEY,
  tenant_id    TEXT NOT NULL,
  full_name    TEXT NOT NULL,
  work_email   TEXT NOT NULL,
  department   TEXT NOT NULL,
  job_title    TEXT NOT NULL,
  hire_date    DATE NOT NULL,
  manager_id   BIGINT
);
COMMENT ON TABLE employees IS 'Employees of each tenant company.';
COMMENT ON COLUMN employees.full_name IS 'Employee name (personal data).';
COMMENT ON COLUMN employees.work_email IS 'Employee email address (personal data).';
COMMENT ON COLUMN employees.department IS 'Department: sales, support, engineering, finance, operations or marketing.';

CREATE TABLE salaries (
  employee_id     BIGINT PRIMARY KEY,
  tenant_id       TEXT NOT NULL,
  base_pay        NUMERIC(12, 2) NOT NULL,
  annual_bonus    NUMERIC(12, 2) NOT NULL,
  currency        TEXT NOT NULL,
  effective_from  DATE NOT NULL
);
COMMENT ON TABLE salaries IS 'Employee pay. Sensitive: readable only as aggregates over groups of at least five employees, and only after a second person approves.';
COMMENT ON COLUMN salaries.base_pay IS 'Annual base pay.';
COMMENT ON COLUMN salaries.annual_bonus IS 'Bonus paid for the last year.';

CREATE TABLE web_events (
  event_id     BIGINT PRIMARY KEY,
  tenant_id    TEXT NOT NULL,
  customer_id  BIGINT,
  occurred_at  TIMESTAMPTZ NOT NULL,
  event_type   TEXT NOT NULL,
  page         TEXT NOT NULL,
  device       TEXT NOT NULL
);
COMMENT ON TABLE web_events IS 'Storefront clickstream (large table). Scanning it without filters is expensive.';
COMMENT ON COLUMN web_events.event_type IS 'Event type: page_view, search, add_to_cart or checkout.';
COMMENT ON COLUMN web_events.customer_id IS 'Signed-in customer; empty for anonymous visitors.';

