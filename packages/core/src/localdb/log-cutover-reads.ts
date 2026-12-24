import { z } from "zod";
import {
  ciphertextLogMetadata,
  streamLogMetadataHash,
  type StreamLogMetadata,
} from "../stream-sync/log-metadata.js";
import { computeDataPointId } from "../sync/data-point-id.js";
import {
  sameHash,
  type StreamLogCommitment,
} from "./log-replication-evidence.js";
import {
  createGatewaySuccessorRead,
  gatewayCutoverRequests,
  type GatewayCutoverRequests,
  type VerifyStreamLogSuccessor,
} from "./log-successor-read.js";

export type {
  StreamLogSuccessor,
  VerifyStreamLogSuccessor,
} from "./log-successor-read.js";

const hash = z.custom<`0x${string}`>(
  (value) => typeof value === "string" && /^0x[0-9a-f]{64}$/.test(value),
);
const legacyMetadata = z.strictObject({
  v: z.literal(2),
  scope: z.string(),
  collectedAt: z.iso.datetime(),
  maxRunStamp: z.int().nonnegative(),
  runStampsDigest: hash,
  sizeBytes: z.int().positive(),
});
const legacyBasis = z.strictObject({
  scope: z.string(),
  version: z
    .string()
    .regex(/^[1-9][0-9]*$/)
    .transform(Number)
    .pipe(z.int()),
  dataHash: hash,
  metadataHash: hash,
  metadata: z.union([z.record(z.string(), z.unknown()), z.null()]),
  finalized: z.boolean(),
  blockNumber: z.int().nonnegative().nullable(),
  observedAt: z.iso.datetime(),
});
export interface LegacyCutoverBasis extends StreamLogCommitment {
  readonly metadata: StreamLogMetadata | null;
  readonly finalized: boolean;
  readonly blockNumber: number | null;
  readonly observedAt: string;
}

export function createGatewayCutoverReads(
  input: GatewayCutoverRequests & {
    readonly verifySuccessor: VerifyStreamLogSuccessor;
  },
) {
  const { ownerAddress, request, read } = gatewayCutoverRequests(input);

  async function readLegacyBasis(
    scope: string,
    signal?: AbortSignal,
  ): Promise<LegacyCutoverBasis | null> {
    const json = await read("legacy-basis", scope, signal);
    if (json === null) return null;
    const basis = legacyBasis.parse(json);
    if (basis.scope !== scope)
      throw new Error("Gateway returned a different legacy scope");
    const metadata =
      basis.metadata &&
      (ciphertextLogMetadata(basis.metadata, scope) ??
        legacyMetadata.parse(basis.metadata));
    if (
      metadata &&
      (metadata.scope !== scope ||
        !sameHash(await streamLogMetadataHash(metadata), basis.metadataHash))
    )
      throw new Error("Gateway legacy basis metadata does not match");
    return {
      scope,
      position: basis.version,
      dataHash: basis.dataHash,
      metadataHash: basis.metadataHash,
      metadata,
      finalized: basis.finalized,
      blockNumber: basis.blockNumber,
      observedAt: basis.observedAt,
    };
  }

  return {
    legacyBasis: readLegacyBasis,
    async repairLegacyBasis(
      basis: LegacyCutoverBasis,
      metadata: StreamLogMetadata,
      signal?: AbortSignal,
    ): Promise<LegacyCutoverBasis | null> {
      if (!basis.finalized || basis.metadata !== null)
        throw new Error(
          "Only a finalized legacy basis missing metadata can be repaired",
        );
      if (
        metadata.scope !== basis.scope ||
        !sameHash(await streamLogMetadataHash(metadata), basis.metadataHash)
      )
        throw new Error("Legacy basis metadata does not match");
      const query = new URLSearchParams({
        user: ownerAddress,
        scope: basis.scope,
        version: String(basis.position),
        dataHash: basis.dataHash,
        metadataHash: basis.metadataHash,
      });
      const id = computeDataPointId(ownerAddress, basis.scope);
      const { status, json } = await request(
        `/v1/data/${id}/versions?${query}`,
        signal,
        { method: "POST", json: { metadata } },
      );
      if (
        status !== 200 ||
        !z.object({ kind: z.literal("metadata") }).safeParse(json).success
      )
        throw new Error("Gateway did not repair the legacy basis");
      return readLegacyBasis(basis.scope, signal);
    },
    successor: createGatewaySuccessorRead(input),
  };
}
