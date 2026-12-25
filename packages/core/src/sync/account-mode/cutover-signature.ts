import {
  getAddress,
  isAddress,
  keccak256,
  toHex,
  type Address,
  type Hex,
} from "viem";
import type { ServerSigner } from "../../signing/signer.js";
import { ProtocolError } from "../../errors/catalog.js";

// Policy 3 is immutable: the hash commits to the exact gateway write policy.
export const NAMESPACE_CLAUSES =
  "canonical=nonempty-no-whitespace-no-controls-0000-001f-007f;comparison=case-sensitive-no-decoding-or-normalization;allowed=vana.system.dot-nonempty,pdpp.dot-connector-without-dot-or-tilde-then-tilde-and-empty-or-16-lowercase-hex-then-optional-dot-nonempty-stream,pdpp_replica_v1.dot-32-lowercase-hex";
export const STREAM_CUTOVER_POLICY_HASH = keccak256(
  toHex(
    `gateway-owner-stream-cutover-v3;${NAMESPACE_CLAUSES};operations=post,batch,status;legacy=owner-or-registered-server-signed-exact-tombstone-over-live-head-only;exclusive-replay=read-only;receipt-replay=allowed;adoption=first-receipt-only;pending=let-finish`,
  ),
);
export const STREAM_CUTOVER_TYPES = {
  ActivateOwnerStreamSync: [
    { name: "ownerAddress", type: "address" },
    { name: "policyVersion", type: "uint256" },
    { name: "policyHash", type: "bytes32" },
    { name: "deadline", type: "uint256" },
  ],
} as const;
export interface StreamCutoverMessage {
  ownerAddress: Address;
  policyVersion: bigint;
  policyHash: Hex;
  deadline: bigint;
}

/** Validate a challenge before signing; no caller supplies typed data or policy text. */
export function buildStreamCutoverMessage(
  input: Record<string, unknown>,
  serverOwner: string,
  now = Math.floor(Date.now() / 1000),
): StreamCutoverMessage {
  if (typeof input.owner !== "string" || !isAddress(input.owner)) {
    throw new ProtocolError(
      400,
      "INVALID_ACCOUNT_MODE_OWNER",
      "Invalid owner address",
    );
  }
  if (input.owner.toLowerCase() !== serverOwner.toLowerCase()) {
    throw new ProtocolError(
      403,
      "ACCOUNT_MODE_OWNER_MISMATCH",
      "This server only signs for its own owner",
    );
  }
  if (input.policyVersion !== 3) {
    throw new ProtocolError(
      400,
      "INVALID_CUTOVER_POLICY",
      "Only policy version 3 is supported",
    );
  }
  if (
    typeof input.deadline !== "string" ||
    !/^\d{1,78}$/.test(input.deadline)
  ) {
    throw new ProtocolError(
      400,
      "INVALID_CUTOVER_DEADLINE",
      "Deadline must be an integer string",
    );
  }
  const deadline = BigInt(input.deadline);
  if (deadline < BigInt(now) || deadline > BigInt(now + 900)) {
    throw new ProtocolError(
      400,
      "INVALID_CUTOVER_DEADLINE",
      "Deadline must be within 900 seconds",
    );
  }
  if (
    Object.keys(input).some(
      (key) => !["owner", "policyVersion", "deadline"].includes(key),
    )
  ) {
    throw new ProtocolError(
      400,
      "INVALID_CUTOVER_BODY",
      "Unexpected challenge field",
    );
  }
  return {
    ownerAddress: getAddress(input.owner),
    policyVersion: 3n,
    policyHash: STREAM_CUTOVER_POLICY_HASH,
    deadline,
  };
}

/** Shared Full/Lite signing path; signatures do not change the mode record. */
export async function signStreamCutoverChallenge(
  input: Record<string, unknown>,
  serverOwner: string,
  signer: Required<Pick<ServerSigner, "signStreamCutover">>,
) {
  const message = buildStreamCutoverMessage(input, serverOwner);
  const signature = await signer.signStreamCutover(message);
  return {
    ...message,
    policyVersion: Number(message.policyVersion),
    deadline: String(message.deadline),
    signature,
  };
}
