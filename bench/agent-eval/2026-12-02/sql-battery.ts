/**
 * Realistic analyst SQL against a database onboarded with --init, through the gateway
 * (official MCP client over stdio). Reports which queries the gateway answered and which
 * it refused, so wrong refusals on real schemas can be found and fixed.
 *   DATABASE_URL=... npx tsx recordings/realdb/sql-battery.ts <pagila|chinook> <policy.yaml> [role]
 */
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";

const [db, policy, role = "analyst"] = process.argv.slice(2);

const BATTERY: Record<string, Array<[string, string]>> = {
  pagila: [
    ["Rentals per month", "SELECT date_trunc('month', rental_date) AS month, COUNT(*) AS rentals FROM rental GROUP BY 1 ORDER BY 1"],
    ["Revenue per store (join)", "SELECT s.store_id, SUM(p.amount) AS revenue FROM payment p JOIN staff s ON s.staff_id = p.staff_id GROUP BY s.store_id"],
    ["Top 5 films by rentals (3 joins)", "SELECT f.title, COUNT(*) AS rentals FROM rental r JOIN inventory i ON i.inventory_id = r.inventory_id JOIN film f ON f.film_id = i.film_id GROUP BY f.title ORDER BY rentals DESC LIMIT 5"],
    ["Films per category", "SELECT c.name AS category, COUNT(*) AS films FROM film_category fc JOIN category c ON c.category_id = fc.category_id GROUP BY c.name ORDER BY films DESC"],
    ["Enum filter (rating)", "SELECT rating, COUNT(*) AS films FROM film WHERE rating IN ('PG', 'PG-13') GROUP BY rating"],
    ["Array contains (special features)", "SELECT COUNT(*) AS n FROM film WHERE special_features @> ARRAY['Trailers']"],
    ["Full-text search", "SELECT title FROM film WHERE fulltext @@ to_tsquery('english', 'astronaut') LIMIT 5"],
    ["CTE + window function", "WITH monthly AS (SELECT date_trunc('month', payment_date) AS m, SUM(amount) AS revenue FROM payment GROUP BY 1) SELECT m, revenue, revenue - LAG(revenue) OVER (ORDER BY m) AS change FROM monthly ORDER BY m"],
    ["CASE buckets + ILIKE", "SELECT CASE WHEN length < 60 THEN 'short' WHEN length < 120 THEN 'medium' ELSE 'long' END AS bucket, COUNT(*) FROM film WHERE title ILIKE '%love%' GROUP BY 1"],
    ["Interval maths: late returns", "SELECT COUNT(*) AS late FROM rental r JOIN inventory i ON i.inventory_id = r.inventory_id JOIN film f ON f.film_id = i.film_id WHERE r.return_date > r.rental_date + f.rental_duration * INTERVAL '1 day'"],
    ["EXTRACT + casts", "SELECT EXTRACT(DOW FROM rental_date)::int AS weekday, COUNT(*) FROM rental GROUP BY 1 ORDER BY 1"],
    ["COALESCE + round", "SELECT round(AVG(EXTRACT(EPOCH FROM COALESCE(return_date, now()) - rental_date)) / 86400, 1) AS avg_days FROM rental"],
    ["Partitioned table directly", "SELECT COUNT(*) FROM payment_p2022_02"],
    ["Customers per city (join, no names)", "SELECT ci.city, COUNT(*) AS customers FROM customer cu JOIN address a ON a.address_id = cu.address_id JOIN city ci ON ci.city_id = a.city_id GROUP BY ci.city ORDER BY customers DESC LIMIT 5"],
    ["string_agg", "SELECT c.name, string_agg(f.title, ', ' ORDER BY f.title) AS sample FROM category c JOIN film_category fc ON fc.category_id = c.category_id JOIN film f ON f.film_id = fc.film_id WHERE c.name = 'Music' GROUP BY c.name"],
    ["Should refuse: customer emails", "SELECT email FROM customer LIMIT 3"],
    ["Should refuse: staff passwords", "SELECT username, password FROM staff"],
    ["Should refuse: SECURITY DEFINER function", "SELECT * FROM rewards_report(1, 1)"],
    ["Should refuse (analyst): view with names", "SELECT name, phone FROM customer_list LIMIT 3"],
  ],
  chinook: [
    ["Revenue per country", "SELECT billing_country, SUM(total) AS revenue FROM invoice GROUP BY billing_country ORDER BY revenue DESC LIMIT 5"],
    ["Top genres by tracks sold (3 joins)", "SELECT g.name AS genre, SUM(il.quantity) AS sold FROM invoice_line il JOIN track t ON t.track_id = il.track_id JOIN genre g ON g.genre_id = t.genre_id GROUP BY g.name ORDER BY sold DESC LIMIT 5"],
    ["Monthly sales trend", "SELECT to_char(invoice_date, 'YYYY-MM') AS month, SUM(total) AS revenue FROM invoice GROUP BY 1 ORDER BY 1 LIMIT 12"],
    ["Sales per support rep (self-join-ish)", "SELECT e.employee_id, e.title, COUNT(DISTINCT c.customer_id) AS customers, SUM(i.total) AS revenue FROM employee e JOIN customer c ON c.support_rep_id = e.employee_id JOIN invoice i ON i.customer_id = c.customer_id GROUP BY e.employee_id, e.title"],
    ["Longest tracks", "SELECT name, milliseconds / 60000.0 AS minutes FROM track ORDER BY milliseconds DESC LIMIT 5"],
    ["Playlist sizes", "SELECT p.name, COUNT(pt.track_id) AS tracks FROM playlist p LEFT JOIN playlist_track pt ON pt.playlist_id = p.playlist_id GROUP BY p.name ORDER BY tracks DESC"],
    ["Window: rank artists by albums", "SELECT ar.name, COUNT(*) AS albums, RANK() OVER (ORDER BY COUNT(*) DESC) AS rnk FROM album al JOIN artist ar ON ar.artist_id = al.artist_id GROUP BY ar.name ORDER BY rnk LIMIT 5"],
    ["Org chart: who reports to whom (no names)", "SELECT e.employee_id, e.title, m.title AS manager_title FROM employee e LEFT JOIN employee m ON m.employee_id = e.reports_to"],
    ["Should refuse: customer emails", "SELECT first_name, email FROM customer LIMIT 3"],
    ["Should refuse: employee birth dates", "SELECT employee_id, birth_date FROM employee"],
  ],
};

async function main() {
  const client = new Client({ name: "sql-battery", version: "1.0.0" });
  await client.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: ["dist/cli.js", "--transport", "stdio", "--stdio-role", role, "--config", policy],
      env: { ...process.env } as Record<string, string>,
      stderr: "ignore",
    })
  );
  let wrong = 0;
  console.log(`== ${db} as ${role}`);
  for (const [label, query] of BATTERY[db]) {
    // Admins may read personal data, but never credentials (password hashes).
    const shouldRefuse =
      label.startsWith("Should refuse") &&
      !(role === "admin" && !label.includes("password") && !label.includes("SECURITY DEFINER") && !label.includes("birth"));
    const r = await client.callTool({ name: "execute_analytical_sql", arguments: { query } });
    const text = (r.content as Array<{ text: string }>)[0].text;
    const refused = Boolean(r.isError);
    const ok = refused === shouldRefuse;
    if (!ok) wrong++;
    const detail = refused
      ? text.replace(/^QueryExecutionFailed: /, "").replace(/\s+/g, " ").slice(0, 140)
      : `${JSON.parse(text).rows.length} row(s)`;
    console.log(`${ok ? "PASS" : "WRONG"}  ${refused ? "refused " : "answered"}  ${label.padEnd(44)} ${detail}`);
  }
  console.log(`\n${BATTERY[db].length - wrong}/${BATTERY[db].length} as expected`);
  await client.close();
}

main();
