/**
 * Schema-qualified object name parsing and ambiguity-safe resolution (Phase 0 P0-5).
 *
 * Supports optional `schema.table` identifiers in policies and SQL while keeping
 * unqualified names backward-compatible when unambiguous. If the same table name
 * exists in multiple allowed schemas, unqualified references fail closed.
 */

export interface QualifiedObjectName {
  schema?: string;
  table: string;
  qualified: string;
}

export interface ObjectResolutionIndex {
  /** All known canonical table/view keys (e.g. "customers", "billing.invoices"). */
  knownObjects: ReadonlySet<string>;
  /** Unqualified lowercase name -> matching canonical keys in knownObjects. */
  byUnqualified: ReadonlyMap<string, readonly string[]>;
  /** Unqualified lowercase names present in >1 allowed schema. */
  ambiguousUnqualified: ReadonlySet<string>;
  /** Primary default schema ("public" for Postgres, "main" for SQLite). */
  defaultSchema: string;
}

/** Parses `table` or `schema.table` into normalized lowercase components. */
export function parseObjectName(raw: string): QualifiedObjectName {
  const normalized = raw.trim().toLowerCase();
  const dot = normalized.indexOf(".");
  if (dot === -1) {
    return { table: normalized, qualified: normalized };
  }
  const schema = normalized.slice(0, dot);
  const table = normalized.slice(dot + 1);
  return { schema, table, qualified: `${schema}.${table}` };
}

/**
 * Splits a `pii.transforms` key (`table.column` or `schema.table.column`) into
 * canonical object key (`table` or `schema.table`) and column name.
 */
export function parseTransformKey(raw: string): { table: string; column: string } {
  const parts = raw.trim().toLowerCase().split(".");
  if (parts.length === 3) {
    return { table: `${parts[0]}.${parts[1]}`, column: parts[2] };
  }
  return { table: parts[0], column: parts[1] ?? "" };
}

/**
 * Builds an index from canonical object names (`table` or `schema.table`) for
 * fast, deterministic resolution during SQL AST validation.
 */
export function buildObjectResolutionIndex(
  knownObjectNames: Iterable<string>,
  defaultSchema = "public",
  ambiguousNames: Iterable<string> = []
): ObjectResolutionIndex {
  const knownObjects = new Set<string>();
  const byUnqualifiedMap = new Map<string, Set<string>>();

  for (const raw of knownObjectNames) {
    const parsed = parseObjectName(raw);
    if (!parsed.table) continue;
    knownObjects.add(parsed.qualified);
    let bucket = byUnqualifiedMap.get(parsed.table);
    if (!bucket) {
      bucket = new Set<string>();
      byUnqualifiedMap.set(parsed.table, bucket);
    }
    bucket.add(parsed.qualified);
  }

  const byUnqualified = new Map<string, readonly string[]>();
  const ambiguousUnqualified = new Set<string>(
    [...ambiguousNames].map((n) => n.trim().toLowerCase()).filter(Boolean)
  );
  for (const [unqual, matches] of byUnqualifiedMap.entries()) {
    const arr = [...matches].sort();
    byUnqualified.set(unqual, arr);
    if (arr.length > 1) {
      ambiguousUnqualified.add(unqual);
    }
  }

  return {
    knownObjects,
    byUnqualified,
    ambiguousUnqualified,
    defaultSchema: defaultSchema.trim().toLowerCase() || "public",
  };
}

/**
 * Resolves a SQL table reference `(schema, table)` against the known object index.
 * Returns the canonical key used in policy/metadata maps, or a descriptive failure.
 */
export function resolveSqlObjectReference(
  schema: string | undefined,
  table: string,
  index: ObjectResolutionIndex
): { ok: true; canonical: string } | { ok: false; reason: string } {
  const normTable = table.trim().toLowerCase();
  const normSchema = schema?.trim().toLowerCase() || undefined;

  if (normSchema) {
    const qualified = `${normSchema}.${normTable}`;
    if (index.knownObjects.has(qualified)) {
      return { ok: true, canonical: qualified };
    }
    // Backward compatibility: policy declared unqualified `customers` in primary schema,
    // and query explicitly wrote `public.customers` (or `main.customers`).
    if (
      normSchema === index.defaultSchema &&
      index.knownObjects.has(normTable) &&
      !index.ambiguousUnqualified.has(normTable)
    ) {
      return { ok: true, canonical: normTable };
    }
    return {
      ok: false,
      reason: `Access denied: table '${qualified}' is not in the authorized catalog.`,
    };
  }

  if (index.ambiguousUnqualified.has(normTable)) {
    const candidates = index.byUnqualified.get(normTable) ?? [];
    const detail = candidates.length > 0 ? ` (${candidates.join(", ")})` : "";
    return {
      ok: false,
      reason: `Ambiguous table reference '${normTable}' exists in multiple schemas${detail}; qualify it as schema.table.`,
    };
  }

  if (index.knownObjects.has(normTable)) {
    return { ok: true, canonical: normTable };
  }

  const matches = index.byUnqualified.get(normTable);
  if (matches && matches.length === 1) {
    return { ok: true, canonical: matches[0] };
  }
  if (matches && matches.length > 1) {
    return {
      ok: false,
      reason: `Ambiguous table reference '${normTable}' exists in multiple schemas (${matches.join(", ")}); qualify it as schema.table.`,
    };
  }

  return {
    ok: false,
    reason: `Access denied: table '${normTable}' is not in the authorized catalog.`,
  };
}
