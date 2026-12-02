-- Foreign keys and indexes, added after the bulk load: validating each key once over the
-- whole table is much faster than checking it row by row during the inserts.

ALTER TABLE customers       ADD FOREIGN KEY (tenant_id) REFERENCES tenants (tenant_id);
ALTER TABLE products        ADD FOREIGN KEY (tenant_id) REFERENCES tenants (tenant_id);
ALTER TABLE orders          ADD FOREIGN KEY (tenant_id) REFERENCES tenants (tenant_id),
                            ADD FOREIGN KEY (customer_id) REFERENCES customers (customer_id);
ALTER TABLE order_items     ADD FOREIGN KEY (tenant_id) REFERENCES tenants (tenant_id),
                            ADD FOREIGN KEY (order_id) REFERENCES orders (order_id),
                            ADD FOREIGN KEY (product_id) REFERENCES products (product_id);
ALTER TABLE invoices        ADD FOREIGN KEY (tenant_id) REFERENCES tenants (tenant_id),
                            ADD FOREIGN KEY (order_id) REFERENCES orders (order_id);
ALTER TABLE support_tickets ADD FOREIGN KEY (tenant_id) REFERENCES tenants (tenant_id),
                            ADD FOREIGN KEY (customer_id) REFERENCES customers (customer_id);
ALTER TABLE employees       ADD FOREIGN KEY (tenant_id) REFERENCES tenants (tenant_id),
                            ADD FOREIGN KEY (manager_id) REFERENCES employees (employee_id);
ALTER TABLE salaries        ADD FOREIGN KEY (tenant_id) REFERENCES tenants (tenant_id),
                            ADD FOREIGN KEY (employee_id) REFERENCES employees (employee_id);
ALTER TABLE web_events      ADD FOREIGN KEY (tenant_id) REFERENCES tenants (tenant_id),
                            ADD FOREIGN KEY (customer_id) REFERENCES customers (customer_id);

CREATE INDEX orders_tenant_date_idx ON orders (tenant_id, order_date);
CREATE INDEX order_items_order_idx ON order_items (order_id);
CREATE INDEX invoices_tenant_status_idx ON invoices (tenant_id, status);
CREATE INDEX tickets_tenant_opened_idx ON support_tickets (tenant_id, opened_at);
CREATE INDEX web_events_tenant_time_idx ON web_events (tenant_id, occurred_at);

ANALYZE;
