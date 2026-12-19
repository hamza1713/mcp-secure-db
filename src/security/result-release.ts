/** Measure the UTF-8 MCP result, including JSON escapes, before handing it to the transport. */
export function checkedResult(payload: unknown, maxBytes: number) {
  const result = { content: [{ type: "text" as const, text: JSON.stringify(payload, null, 2) }] };
  if (Buffer.byteLength(JSON.stringify(result), "utf8") > maxBytes) {
    throw new Error("ResultTooLarge: response exceeds the configured byte limit. No rows released.");
  }
  return result;
}
