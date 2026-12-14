/**
 * Masking and tokenization of PII columns (Phase 2 M3).
 *
 * A role or agent with `pii_mode: transform` may select a PII column listed
 * under `pii.transforms` only as a plain column in the top-level SELECT list
 * (the validator enforces this); the gateway then rewrites that output column
 * before anything leaves the server:
 *
 * - email:    first character and domain kept (a***@example.com)
 * - last4:    last four characters kept (****1234)
 * - redact:   value replaced ([REDACTED])
 * - tokenize: stable keyed token (tok_...), the same for equal values within a
 *             tenant, so rows can be grouped or counted without the raw value.
 *             HMAC-SHA256 with a per-tenant key derived (HKDF) from
 *             MCP_SECURE_DB_TOKENIZE_KEY, so tokens differ across tenants.
 */
import crypto from "node:crypto";

import type { TransformedOutput } from "../types.js";
export type { TransformedOutput };

export const REDACTED = "[REDACTED]";
const MIN_TOKENIZE_KEY_BYTES = 32;

export function maskEmail(value: string): string {
  const at = value.lastIndexOf("@");
  if (at <= 0) return REDACTED;
  return `${value[0]}***@${value.slice(at + 1)}`;
}

export function maskLast4(value: string): string {
  if (value.length <= 4) return "****";
  return `****${value.slice(-4)}`;
}

/** Reads and checks the tokenization root key (null when unset). */
export function readTokenizeKey(env: NodeJS.ProcessEnv = process.env): Buffer | null {
  const raw = env.MCP_SECURE_DB_TOKENIZE_KEY?.trim();
  if (!raw) return null;
  const key = /^[0-9a-f]+$/i.test(raw) && raw.length % 2 === 0 ? Buffer.from(raw, "hex") : Buffer.from(raw, "utf8");
  if (key.length < MIN_TOKENIZE_KEY_BYTES) {
    throw new Error(
      `ConfigurationError: MCP_SECURE_DB_TOKENIZE_KEY must be at least ${MIN_TOKENIZE_KEY_BYTES} bytes.`
    );
  }
  return key;
}

export class Tokenizer {
  private readonly tenantKeys = new Map<string, Buffer>();

  constructor(private readonly rootKey: Buffer) {}

  private keyFor(tenantId: string | undefined): Buffer {
    const scope = tenantId ? `tenant:${tenantId}` : "global";
    let k = this.tenantKeys.get(scope);
    if (!k) {
      k = Buffer.from(
        crypto.hkdfSync("sha256", this.rootKey, "mcp-secure-db/tokenize/v1", scope, 32)
      );
      this.tenantKeys.set(scope, k);
    }
    return k;
  }

  /** Stable token for a value of table.column within a tenant. */
  token(table: string, column: string, value: string, tenantId?: string): string {
    const mac = crypto
      .createHmac("sha256", this.keyFor(tenantId))
      .update(`${table}.${column}\u0000${value}`, "utf8")
      .digest("base64url");
    return `tok_${mac.slice(0, 22)}`;
  }
}

export interface ApplyTransformsOptions {
  tokenizer?: Tokenizer | null;
  tenantId?: string;
  /** Shuffle rows (when the query had no ORDER BY) so scan order cannot leak raw values. */
  shuffle?: boolean;
}

function transformValue(
  value: unknown,
  out: TransformedOutput,
  opts: ApplyTransformsOptions
): unknown {
  if (value === null || value === undefined) return value;
  const text = typeof value === "string" ? value : String(value);
  switch (out.kind) {
    case "email":
      return maskEmail(text);
    case "last4":
      return maskLast4(text);
    case "redact":
      return REDACTED;
    case "tokenize":
      if (!opts.tokenizer) {
        throw new Error(
          "PiiTransformUnavailable: tokenize needs MCP_SECURE_DB_TOKENIZE_KEY; the query was refused."
        );
      }
      return opts.tokenizer.token(out.table, out.column, text, opts.tenantId);
  }
}

/**
 * Resolves each transformed output to its exact column name in `columns`.
 * When `position` (1-based) is provided, it indexes `columns` directly so
 * duplicate-column disambiguation (`col_2`) never masks the wrong column.
 */
export function resolveTransformedColumns(
  columns: readonly string[],
  outputs: readonly TransformedOutput[]
): string[] {
  const resolved: string[] = [];
  for (const out of outputs) {
    if (out.position !== undefined) {
      if (!Number.isInteger(out.position) || out.position < 1 || out.position > columns.length) {
        throw new Error(
          `PiiTransformError: masked column '${out.output}' position ${out.position} is out of range; the query was refused.`
        );
      }
      resolved.push(columns[out.position - 1]);
    } else {
      if (!columns.includes(out.output)) {
        throw new Error(
          `PiiTransformError: masked column '${out.output}' is missing from the result; the query was refused.`
        );
      }
      resolved.push(out.output);
    }
  }
  return resolved;
}

/**
 * Rewrites the transformed output columns in place. Fails closed if a
 * declared output column is missing from the result.
 */
export function applyPiiTransforms(
  columns: readonly string[],
  rows: Record<string, unknown>[],
  outputs: readonly TransformedOutput[],
  opts: ApplyTransformsOptions = {}
): string[] {
  if (outputs.length === 0) return [];
  const targetCols = resolveTransformedColumns(columns, outputs);
  for (const row of rows) {
    for (let i = 0; i < outputs.length; i++) {
      const colName = targetCols[i];
      row[colName] = transformValue(row[colName], outputs[i], opts);
    }
  }
  if (opts.shuffle) {
    for (let i = rows.length - 1; i > 0; i--) {
      const j = crypto.randomInt(i + 1);
      [rows[i], rows[j]] = [rows[j], rows[i]];
    }
  }
  return targetCols;
}
