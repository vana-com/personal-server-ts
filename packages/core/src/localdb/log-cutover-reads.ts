import { HEAD_LIMIT_BYTES } from "@opendatalabs/personal-server-ts-stream-sync";
import { getAddress, type Address } from "viem";
import { z } from "zod";
import { AdditionsBudget, readBoundedJson } from "../additions/budget.js";
import type { RequestSigner } from "../signing/request-signer.js";
import {
  ciphertextLogMetadata,
  streamLogMetadataHash,
  type StreamLogMetadata,
} from "../stream-sync/log-metadata.js";
import {
  RegistryReadRefusedError,
  RegistryUnavailableError,
} from "../stream-sync/ports.js";
import { replicationScopeUri } from "../stream-sync/replication-read-uris.js";
import { computeDataPointId } from "../sync/data-point-id.js";
import {
  sameHash,
  type StreamLogAcceptance,
  type StreamLogCommitment,
} from "./log-replication-evidence.js";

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
const missing = z.strictObject({ error: z.string() });
const successorShape = z.strictObject({
  lifetime: z.string(),
  acceptance: z.unknown(),
});

// At most two signed members, their predecessors and the two cutover slots.
// Use the protocol head limit as the enclosing budget, including JSON copies.
const CUTOVER_RESPONSE_BUDGET = HEAD_LIMIT_BYTES;

export interface LegacyCutoverBasis extends StreamLogCommitment {
  readonly metadata: StreamLogMetadata | null;
  readonly finalized: boolean;
  readonly blockNumber: number | null;
  readonly observedAt: string;
}

export interface StreamLogSuccessor {
  readonly lifetime: string;
  readonly acceptance: StreamLogAcceptance;
}

export type VerifyStreamLogSuccessor = (input: {
  readonly owner: Address;
  readonly legacyScope: string;
  readonly lifetime: string;
  readonly acceptance: unknown;
}) => Promise<StreamLogAcceptance | undefined>;

export function createGatewayCutoverReads(input: {
  readonly origin: string;
  readonly ownerAddress: Address;
  readonly requestSigner: RequestSigner;
  readonly verifySuccessor: VerifyStreamLogSuccessor;
  readonly fetch?: typeof globalThis.fetch;
}) {
  const origin = new URL(input.origin).origin;
  const ownerAddress = getAddress(input.ownerAddress).toLowerCase() as Address;

  const failed = (status: number) =>
    `Gateway cutover request failed (${status})`;

  /** No answer is not a wrong answer: a caller may ask again later. */
  async function request(...given: Parameters<typeof send>) {
    try {
      return await send(...given);
    } catch (error) {
      given[1]?.throwIfAborted();
      if (error instanceof RegistryReadRefusedError) throw error;
      throw new RegistryUnavailableError(
        error instanceof Error ? error.message : String(error),
        { cause: error },
      );
    }
  }

  async function send(
    uri: string,
    signal?: AbortSignal,
    payload?: { metadata: StreamLogMetadata },
  ) {
    signal?.throwIfAborted();
    const method = payload ? "POST" : "GET";
    const body = payload && new TextEncoder().encode(JSON.stringify(payload));
    const authorization = await input.requestSigner.signRequest({
      aud: origin,
      method,
      uri,
      nonce: globalThis.crypto.randomUUID(),
      ...(body && { body }),
    });
    signal?.throwIfAborted();
    const response = await (input.fetch ?? globalThis.fetch)(
      new URL(uri, origin),
      {
        method,
        headers: {
          Authorization: authorization,
          ...(body && { "Content-Type": "application/json" }),
        },
        body,
        signal,
        cache: "no-store",
        redirect: "error",
      },
    );
    const status = response.status;
    if (status !== 200 && status !== 404) {
      await response.body?.cancel();
      throw status === 401 || status === 403
        ? new RegistryReadRefusedError(failed(status), status)
        : new Error(failed(status));
    }
    return {
      status,
      json: await readBoundedJson(
        response,
        new AdditionsBudget(CUTOVER_RESPONSE_BUDGET, undefined, signal),
      ),
    };
  }

  async function read(
    route: "legacy-basis" | "successor",
    scope: string,
    signal?: AbortSignal,
  ) {
    const { status, json } = await request(
      replicationScopeUri(route, ownerAddress, scope),
      signal,
    );
    if (status === 200) return json;
    if (missing.safeParse(json).data?.error === `no-${route}`) return null;
    throw new RegistryUnavailableError(failed(status));
  }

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
        { metadata },
      );
      if (
        status !== 200 ||
        !z.object({ kind: z.literal("metadata") }).safeParse(json).success
      )
        throw new Error("Gateway did not repair the legacy basis");
      return readLegacyBasis(basis.scope, signal);
    },
    async successor(
      legacyScope: string,
      signal?: AbortSignal,
    ): Promise<StreamLogSuccessor | null> {
      const json = await read("successor", legacyScope, signal);
      if (json === null) return null;
      const { lifetime, acceptance: wire } = successorShape.parse(json);
      const acceptance = await input.verifySuccessor({
        owner: ownerAddress,
        legacyScope,
        lifetime,
        acceptance: wire,
      });
      if (!acceptance) throw new Error("Unverified replication successor");
      return { lifetime, acceptance };
    },
  };
}
