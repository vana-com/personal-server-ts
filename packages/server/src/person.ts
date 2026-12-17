/**
 * The parts of a server that reads one person's data for a process in front of
 * it. Nothing reachable from here writes to the Gateway or to storage: the
 * bundle check of packages/front-door holds that.
 */
export { lookUpAccess } from "./access-lookups.js";
export {
  createServerHostedStreamReads,
  hostedReadLimits,
  hostedStreamSyncRead,
  withRequestTimeout,
  type HostedStreamReadsSettings,
} from "./hosted-stream-reads.js";
export { McpGrantRejectedError } from "./mcp/grants.js";
export {
  createPersonMcpExecutor as createHostedMcpExecutor,
  type LoadScopes,
} from "./mcp/hosted-execute.js";
export { createPersonAccess } from "./mcp/person-access.js";
