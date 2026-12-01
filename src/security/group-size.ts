/**
 * Minimum group size for aggregate results (Phase 2 M4).
 *
 * A role or agent with `aggregate_only: true` may read the policy's
 * `aggregates.tables` only through aggregate queries. The validator rejects
 * row-level output, adds a hidden `COUNT(DISTINCT <entity_key>)` column, and
 * the engine drops every group that covers fewer than `min_group_size`
 * distinct entities before the result leaves the gateway.
 *
 * Known limits (documented, not solved here): two queries that differ by one
 * entity can still be compared (differencing), MIN/MAX reveal one member's
 * value, and repeated queries are not tracked. Noise (differential privacy) is
 * a later phase.
 */

/** Every aggregate-only refusal starts with this, so callers can tell it apart. */
export const AGGREGATE_ONLY_ERROR_PREFIX = "Aggregate-only access to";

/** Name of the hidden per-group entity count. */
export const GROUP_SIZE_COLUMN = "__mcp_group_size";

/**
 * Aggregates allowed over protected tables. Functions that concatenate or
 * collect values (group_concat, string_agg, array_agg, json_agg) would return
 * individual values and are not allowed.
 */
export const ALLOWED_GROUP_AGGREGATES = new Set([
  "count",
  "sum",
  "avg",
  "min",
  "max",
  "total",
  "stddev",
  "stddev_pop",
  "stddev_samp",
  "variance",
  "var_pop",
  "var_samp",
]);

/**
 * Drops groups smaller than `minGroupSize` and removes the hidden count
 * column. Fails closed if the column is missing. Returns how many groups were
 * suppressed.
 */
export function suppressSmallGroups(
  columns: string[],
  rows: Record<string, unknown>[],
  column: string,
  minGroupSize: number
): number {
  const idx = columns.indexOf(column);
  if (idx === -1) {
    throw new Error(
      "GroupSizeError: the group-size column is missing from the result; the query was refused."
    );
  }
  columns.splice(idx, 1);
  let kept = 0;
  let suppressed = 0;
  for (const row of rows) {
    const n = Number(row[column]);
    delete row[column];
    if (Number.isFinite(n) && n >= minGroupSize) rows[kept++] = row;
    else suppressed++;
  }
  rows.length = kept;
  return suppressed;
}
