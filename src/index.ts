import "dotenv/config";
import type { MCPServer } from "mcp-use";
import type { QueryEngine } from "./database/query-engine.js";
import {
  installGracefulShutdown,
  isProcessShutdownClaimed,
} from "./lifecycle/shutdown.js";
import {
  createSecureMcpServer,
  requestLogEnabled,
  type CreateSecureMcpServerOptions,
  type SecureMcpServerInstance,
} from "./server.js";

export {
  createSecureMcpServer,
  requestLogEnabled,
  type CreateSecureMcpServerOptions,
  type SecureMcpServerInstance,
};

// ==========================================
// DEFAULT MODULE SINGLETON (backward-compatible)
// ==========================================
const defaultInstance = createSecureMcpServer();

export const activeEngine: QueryEngine = defaultInstance.engine;
export const resolveAuthContext = defaultInstance.resolveAuthContext;
export const handleWhoami = defaultInstance.handleWhoami;
export const handleListTables = defaultInstance.handleListTables;
export const handleDescribeTable = defaultInstance.handleDescribeTable;
export const handleVerifyQuerySafety = defaultInstance.handleVerifyQuerySafety;
export const handleExecuteAnalyticalSql =
  defaultInstance.handleExecuteAnalyticalSql;
export const handleGetSecurityAuditLog =
  defaultInstance.handleGetSecurityAuditLog;
export const handleReadCatalogResource =
  defaultInstance.handleReadCatalogResource;
export const handleReadSecurityRulesResource =
  defaultInstance.handleReadSecurityRulesResource;

// ==========================================
// GRACEFUL SHUTDOWN
// ==========================================
// Used when this module is the entry point (`mcp-use start`). The CLI claims
// shutdown handling for its own instance, so this default hook stays out of the
// way there. Deferred so an importing entry point can claim it first.
if (process.env.VITEST !== "true") {
  setImmediate(() => {
    if (isProcessShutdownClaimed()) return;
    installGracefulShutdown({
      inflight: defaultInstance.inflight,
      steps: [
        { name: "close server", run: () => defaultInstance.server.close() },
        { name: "flush audit and close stores", run: () => defaultInstance.closeResources() },
        { name: "close engine", run: () => activeEngine.close() },
      ],
    });
  });
}

const defaultServer: MCPServer = defaultInstance.server;
export default defaultServer;
