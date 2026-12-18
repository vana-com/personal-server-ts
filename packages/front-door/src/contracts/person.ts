/** Front door <-> person sandbox: HTTP/2 inside the encrypted channel. */

import type {
  HostedSourceId,
  HostedSourcePosition,
} from "@opendatalabs/personal-server-ts-core/hosted-stream-reader";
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
  listPositions(r: {
    requestId: string;
    cursor: string | null;
  }): Promise<PositionPage>;
  signStorageRead(r: {
    requestId: string;
    method: "GET" | "HEAD";
    uri: string;
  }): Promise<{ authorization: string }>; // POST /v1/storage-reads/sign
  signCutoverRead(r: { requestId: string }): Promise<{ authorization: string }>; // POST /v1/cutover-reads/sign
  loadPosition(r: {
    requestId: string;
    source: HostedSourceId;
  }): Promise<HostedSourcePosition | null>; // POST /v1/positions/load
  savePosition(r: {
    requestId: string;
    position: HostedSourcePosition & {
      previousLogHash?: string;
      logBase?: number;
    };
  }): Promise<void>; // PUT /v1/positions, the position as the body
}

// Even with fully escaped connector names, each page fits the 64 KiB callback.
export const POSITION_PAGE_SIZE = 32;
export interface PositionPage {
  sources: HostedSourceId[];
  next: string | null;
}

/** As stream-sync writes them (names.ts), its length limit included. */
const CONNECTOR = /^[^~]{1,256}$/;
const NAMESPACE = /^([0-9a-f]{16})?$/;
const HASH = /^0x[0-9a-f]{64}$/;

export function parseSource(value: unknown): HostedSourceId | null {
  if (!value || typeof value !== "object") return null;
  const { connector, namespace, ...rest } = value as Record<string, unknown>;
  return Object.keys(rest).length === 0 &&
    typeof connector === "string" &&
    CONNECTOR.test(connector) &&
    typeof namespace === "string" &&
    NAMESPACE.test(namespace)
    ? { connector, namespace }
    : null;
}

/** A save also carries the hash used to compare against a concurrent writer. */
export function parsePositionSave(value: unknown) {
  if (!value || typeof value !== "object") return null;
  const { previousLogHash, logBase, ...rest } = value as Record<
    string,
    unknown
  >;
  if (
    previousLogHash !== undefined &&
    (typeof previousLogHash !== "string" || !HASH.test(previousLogHash))
  )
    return null;
  const position = parsePosition(rest);
  if (!position) return null;
  if (
    logBase !== undefined &&
    (typeof logBase !== "number" ||
      !Number.isSafeInteger(logBase) ||
      logBase < 0 ||
      logBase >= position.logPosition)
  )
    return null;
  return { position, previousLogHash, logBase };
}

/** Exactly the fields of a position, or null. */
export function parsePosition(value: unknown): HostedSourcePosition | null {
  if (typeof value !== "object" || value === null) return null;
  const {
    connector,
    namespace,
    controlVersion,
    logPosition,
    logHash,
    ...rest
  } = value as Record<string, unknown>;
  const source = parseSource({ connector, namespace });
  const isCount = (n: unknown): n is number =>
    Number.isSafeInteger(n) && (n as number) >= 0;
  if (
    Object.keys(rest).length > 0 ||
    !source ||
    !isCount(controlVersion) ||
    !isCount(logPosition) ||
    (logHash !== undefined &&
      (typeof logHash !== "string" || !HASH.test(logHash)))
  )
    return null;
  return {
    ...source,
    controlVersion,
    logPosition,
    ...(logHash === undefined ? {} : { logHash }),
  };
}
