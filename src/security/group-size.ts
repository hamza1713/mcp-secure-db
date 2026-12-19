/**
 * Minimum group size and aggregate privacy hardening (Phase 2 M4 + Phase 0 P0-4).
 *
 * A role or agent with `aggregate_only: true` may read the policy's
 * `aggregates.tables` only through aggregate queries. The validator rejects
 * row-level output, blocks `MIN`/`MAX` unless `allow_min_max: true`,
 * optionally restricts WHERE/HAVING/ON filters to `allowed_filter_columns`,
 * adds a hidden `COUNT(DISTINCT <entity_key>)` column, and the engine drops
 * every group smaller than `min_group_size` before applying optional DP noise
 * or rounding.
 */
import crypto from "node:crypto";

/** Every aggregate-only refusal starts with this, so callers can tell it apart. */
export const AGGREGATE_ONLY_ERROR_PREFIX = "Aggregate-only access to";

/** Name of the hidden per-group entity count. */
export const GROUP_SIZE_COLUMN = "__mcp_group_size";

/** Safe non-extreme aggregates permitted for aggregate_only roles. */
export const SAFE_GROUP_AGGREGATES = new Set([
  "count",
  "sum",
  "avg",
  "total",
  "stddev",
  "stddev_pop",
  "stddev_samp",
  "variance",
  "var_pop",
  "var_samp",
]);

/** Extreme-value aggregates blocked by default unless `allow_min_max: true`. */
export const EXTREME_GROUP_AGGREGATES = new Set(["min", "max"]);

/** Backward-compatible union including extreme aggregates. */
export const ALLOWED_GROUP_AGGREGATES = new Set([
  ...SAFE_GROUP_AGGREGATES,
  ...EXTREME_GROUP_AGGREGATES,
]);

export function isAllowedGroupAggregate(name: string, allowMinMax = false): boolean {
  const lower = name.toLowerCase();
  if (SAFE_GROUP_AGGREGATES.has(lower)) return true;
  if (allowMinMax && EXTREME_GROUP_AGGREGATES.has(lower)) return true;
  return false;
}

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

/** Samples a zero-mean Laplace(0, scale) random variate using Node's CSPRNG. */
export function sampleLaplace(scale: number): number {
  if (!Number.isFinite(scale) || scale <= 0) return 0;
  // Draw a 48-bit integer in [1, 2^48 - 1] so u is strictly inside (-0.5, 0.5)
  const raw = crypto.randomBytes(6).readUIntBE(0, 6);
  const clamped = raw === 0 ? 1 : raw === 0xffffffffffff ? 0xfffffffffffe : raw;
  const u = clamped / 0x1000000000000 - 0.5;
  if (u === 0) return 0;
  const sign = u < 0 ? -1 : 1;
  return -scale * sign * Math.log(1 - 2 * Math.abs(u));
}

export interface AggregatePrivacyOptions {
  noiseMode: "none" | "rounding" | "laplace";
  countRoundingStep?: number;
  epsilon?: number;
  /** Non-aggregate GROUP BY column names (lowercased) excluded from perturbation. */
  groupByColumns?: ReadonlySet<string>;
  numericTextColumns?: ReadonlySet<string>;
}

/**
 * Applies post-query rounding or differential-privacy Laplace noise to numeric
 * aggregate outputs while leaving GROUP BY keys untouched.
 */
export function applyAggregatePrivacyPostProcess(
  columns: readonly string[],
  rows: Record<string, unknown>[],
  options: AggregatePrivacyOptions
): void {
  if (options.noiseMode === "none" || rows.length === 0) return;
  const groupCols = options.groupByColumns ?? new Set<string>();
  const step = Math.max(2, Math.trunc(options.countRoundingStep ?? 5));
  const epsilon = Math.max(0.05, options.epsilon ?? 1.0);
  const scale = 1 / epsilon;

  for (const row of rows) {
    for (const col of columns) {
      if (groupCols.has(col.toLowerCase())) continue;
      let raw = row[col];
      if (typeof raw === "string" && options.numericTextColumns?.has(col)) {
        // PostgreSQL sends int8 and numeric in decimal text. Round in integer
        // units of the original scale, including ties toward positive infinity.
        if (raw.length > 4096 || !/^-?\d+(?:\.\d+)?$/.test(raw)) {
          throw new Error("AggregatePrivacyError: unsupported numeric representation.");
        }
        const [whole, fraction = ""] = raw.split(".");
        const units = BigInt(whole + fraction);
        const scaleFactor = 10n ** BigInt(fraction.length);
        if (options.noiseMode === "rounding") {
          const divisor = BigInt(step) * scaleFactor;
          const remainder = ((units % divisor) + divisor) % divisor;
          row[col] = String((units - remainder + (remainder * 2n >= divisor ? divisor : 0n)) / scaleFactor);
          continue;
        }
        if (units % scaleFactor !== 0n || !Number.isSafeInteger(Number(raw))) {
          throw new Error("AggregatePrivacyError: noise cannot safely represent this numeric value.");
        }
        raw = Number(raw);
      }
      if (typeof raw !== "number" || !Number.isFinite(raw)) continue;
      const wasInt = Number.isInteger(raw);
      if (options.noiseMode === "rounding") {
        const rounded = Math.round(raw / step) * step;
        row[col] = raw >= 0 ? Math.max(0, rounded) : rounded;
      } else if (options.noiseMode === "laplace") {
        const noisy = raw + sampleLaplace(scale);
        if (wasInt) {
          const r = Math.round(noisy);
          row[col] = raw >= 0 ? Math.max(0, r) : r;
        } else {
          row[col] = Math.round(noisy * 100) / 100;
        }
      }
    }
  }
}
