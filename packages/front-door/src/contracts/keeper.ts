/** Node -> keeper, on a Unix socket only the Node user may open. */

import type { DynamoCredentials } from "./dynamo.js";
import type { Hex } from "viem";
import type { OwnerHandoff } from "./handoff.js";
import type { Slot } from "./host.js";

export interface DynamoBlob {
  region: string;
  tableName: string;
  blob: string;
}

/**
 * The keeper of a front door.
 *
 * Node is trusted for every key this derives: it may ask for any person's keys
 * and for the token, state and TLS keys and DynamoDB credentials. The seed,
 * evidence signing keys and DynamoDB unsealing key stay in the keeper.
 */
export interface FrontKeeper {
  openDynamo(input: DynamoBlob): Promise<DynamoCredentials>;
  status(): Promise<KeeperStatus>;
  /** The keeper fixes the purpose per path; vectors/README.md has the table. */
  deriveKey(path: KeyPath): Promise<DerivedKey>;
  /** Attest SHA-256 of the exact CSR PEM under a separate purpose. Returns bare hex. */
  attestCsr(reportData: Uint8Array): Promise<string>;
  /**
   * Attests one identity. `reportData` is keccak256(userPsId || wallet address),
   * exactly 32 bytes; any other length is refused with `not-allowed`. The
   * document's `user_data` is enc("vana-fd/identity/v1", reportData), so it can
   * never pass as a handoff document or the reverse. vectors/README.md has `enc`.
   * `appId` is 20 bytes; `composeHash` is SHA-256 of the 48 raw PCR0 bytes.
   */
  info(
    reportData: Uint8Array,
  ): Promise<{ appId: Hex; composeHash: Hex; attestationDocument: Hex }>;
  /**
   * Full handoff. Resolves after the person's `ready`, with two local sockets
   * that the keeper moves bytes for. Rejects with KeeperRefused.
   */
  assign(i: { slot: Slot; secret: OwnerHandoff }): Promise<Session>;
  release(sessionId: string): Promise<void>;
}

/** The keeper of a person sandbox. */
export interface PersonKeeper {
  status(): Promise<KeeperStatus>;
  /** Resolves once per life, when a verified front door has delivered the secret. */
  assignment(): Promise<{ session: Session; secret: OwnerHandoff }>;
  /** Sends the encrypted `ready`. */
  ready(sessionId: string): Promise<void>;
  refuse(sessionId: string, reason: "bad-secret" | "failed"): Promise<void>;
}

export interface KeeperStatus {
  role: "front" | "user";
  pcr0: Hex;
  /** Always "waiting" in a person sandbox. */
  seed: "waiting" | "ready" | "refused";
  refusal?: RefusalReason;
  /** Guest clock minus signed NSM time. */
  clockDriftMs: number;
}

/** `Hex` is a userPsId: 32 bytes, lowercase. Versions start at 1. */
export type KeyPath =
  | `users/${Hex}/wallet/ethereum/secp256k1/v${number}`
  | `users/${Hex}/secrets/master-signature/v${number}`
  | `users/${Hex}/secrets/drk/v${number}`
  | "mcp/ingress/state/v1"
  | "front/state-lookup/v1"
  | "front/tokens/v1"
  | `front/tls/${string}/v1`;

/** See KeyDeriver in keys/key-deriver.ts for the chain. */
export interface DerivedKey {
  key: Uint8Array;
  signatureChain: [Uint8Array, Uint8Array];
}

export interface Session {
  sessionId: string;
  /** Unix socket path. Front door is the HTTP/2 client. */
  requestsSocket: string;
  /** Unix socket path. Front door is the HTTP/2 server. */
  callbacksSocket: string;
  closed: Promise<{ reason: SessionEnd }>;
}

export type SessionEnd = "released" | "peer-closed" | "tampered" | "clock";

/** Tests compare these names. */
export const REFUSAL_REASONS = [
  "cose-parse",
  "payload",
  "doc-parse",
  "chain",
  "cose-signature",
  "debug-mode",
  "image-not-approved",
  "user-binding",
  "nonce",
  "wrong-role",
  "wrong-purpose",
  "no-pk",
  "already-assigned",
  "not-waiting",
  "seed-commitment-mismatch",
  "seed-already-set",
  "no-seed",
  "sequence",
  "authentication-failed",
  "clock",
  /** The person sandbox could not use the secret. */
  "bad-secret",
  /** The person sandbox gave up, or the handoff timed out or lost a connection. */
  "failed",
  /** An operation this role does not have, or an argument it does not accept. */
  "not-allowed",
] as const;
export type RefusalReason = (typeof REFUSAL_REASONS)[number];

export class KeeperRefused extends Error {
  constructor(readonly reason: RefusalReason) {
    super(reason);
    this.name = "KeeperRefused";
  }
}

/**
 * The socket's lines, one JSON object each. `args` holds the method's arguments
 * by name. Bytes are lowercase hex without `0x`, except in fields typed `Hex`.
 * `Session.closed` is not sent: it is the client's view of `session-end`.
 */
export type KeeperRequest =
  | { id: number; op: "status"; args: Record<string, never> }
  | { id: number; op: "openDynamo"; args: DynamoBlob }
  | { id: number; op: "deriveKey"; args: { path: KeyPath } }
  | { id: number; op: "attestCsr"; args: { reportData: string } }
  | { id: number; op: "info"; args: { reportData: string } }
  | { id: number; op: "assign"; args: { slot: Slot; secret: OwnerHandoff } }
  | { id: number; op: "release"; args: { sessionId: string } }
  | { id: number; op: "assignment"; args: Record<string, never> }
  | { id: number; op: "ready"; args: { sessionId: string } }
  | {
      id: number;
      op: "refuse";
      args: { sessionId: string; reason: "bad-secret" | "failed" };
    };
/** `ok` is null for a method that returns nothing. */
export type KeeperResponse =
  { id: number; ok: unknown } | { id: number; error: RefusalReason };
export interface KeeperEvent {
  event: "session-end";
  sessionId: string;
  reason: SessionEnd;
}
