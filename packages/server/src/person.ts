/**
 * The parts of a server that reads one person's data for a process in front of
 * it. Nothing reachable from here writes to the Gateway or to storage: the
 * bundle check of packages/front-door holds that.
 */
export { withAccessLookups } from "./access-lookups.js";
export { withGatewayDeadlines } from "./gateway-deadlines.js";
export {
  createServerHostedStreamReads,
  hostedReadLimits,
  hostedStreamSyncRead,
  withRequestTimeout,
  type HostedStreamReadsSettings,
} from "./hosted-stream-reads.js";
export { McpGrantRejectedError } from "./mcp/grants.js";
export {
  createHostedMcpExecutor,
  type LoadScopes,
} from "./mcp/hosted-execute.js";
export { createPersonAccess } from "./mcp/person-access.js";
export { readOnlyGateway } from "./read-only-gateway.js";
