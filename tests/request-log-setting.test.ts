import { describe, it, expect } from "vitest";
import { requestLogEnabled } from "../src/index.js";

describe("Per-request console log setting", () => {
  it("is on in development and off in production by default", () => {
    expect(requestLogEnabled({})).toBe(true);
    expect(requestLogEnabled({ NODE_ENV: "development" })).toBe(true);
    expect(requestLogEnabled({ NODE_ENV: "production" })).toBe(false);
  });

  it("MCP_SECURE_DB_REQUEST_LOG overrides the default either way", () => {
    expect(requestLogEnabled({ NODE_ENV: "production", MCP_SECURE_DB_REQUEST_LOG: "true" })).toBe(true);
    expect(requestLogEnabled({ MCP_SECURE_DB_REQUEST_LOG: "false" })).toBe(false);
    expect(requestLogEnabled({ MCP_SECURE_DB_REQUEST_LOG: " FALSE " })).toBe(false);
  });
});
