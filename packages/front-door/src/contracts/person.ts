/** Front door <-> person sandbox: HTTP/2 inside the encrypted channel. */

import type { HostedSourcePosition } from "@opendatalabs/personal-server-ts-core/hosted-stream-reader";
import type { McpConnectionGrant } from "@opendatalabs/personal-server-ts-core/mcp";
import type { Address, Hex } from "viem";

/**
 * Random per request; also in the front door's own log. On a callback it names
 * the live request the callback is for.
 */
export const REQUEST_ID_HEADER = "x-vana-request-id";
/** Remaining milliseconds, not a clock time. */
export const DEADLINE_HEADER = "x-vana-deadline-ms";
/** On the MCP response: base64url(JSON ActivityResult). */
export const ACTIVITY_HEADER = "x-vana-activity";

/** Requests channel: POST. The answer is the MCP response body. */
export const PERSON_MCP_PATH = "/v1/mcp";

export interface PersonMcpRequest {
  /** The MCP JSON-RPC body. */
  message: unknown;
  /**
   * The front door is trusted for which connection is calling. The sandbox
   * loads each grant and the builder from the Gateway itself and checks them
   * against its own owner and chain. The app's private key is never sent.
   */
  connection: {
    id: string;
    granteeAddress: Address;
    granteePublicKey: Hex;
    grants: McpConnectionGrant[];
  };
}

export interface ActivityResult {
  tool: string | null;
  /** Logical names. */
  sources: string[];
  outcome: "ok" | "refused" | "failed";
  count: number | null;
  reason?:
    "source_too_large" | "source_loading" | "not_granted" | "gateway_down";
}

/**
 * Callbacks channel: person sandbox -> front door. The session is the identity;
 * no body names an owner. `requestId` travels in REQUEST_ID_HEADER, not in the
 * body, and without a live request of that name there is no answer.
 */
export interface PersonCallbacks {
  signStorageRead(r: {
    requestId: string;
    method: "GET" | "HEAD";
    uri: string;
  }): Promise<{ authorization: string }>; // POST /v1/storage-reads/sign
  signCutoverRead(r: { requestId: string }): Promise<{ authorization: string }>; // POST /v1/cutover-reads/sign
  savePosition(r: {
    requestId: string;
    position: HostedSourcePosition;
  }): Promise<void>; // PUT /v1/positions, the position as the body
}
