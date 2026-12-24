import { parseScope } from "@opendatalabs/personal-server-ts-stream-sync";
import type { VerifyStreamLogSuccessor } from "./log-successor-read.js";
import {
  encodeAbiParameters,
  hashTypedData,
  keccak256,
  parseAbi,
  recoverTypedDataAddress,
  zeroAddress,
  zeroHash,
  type Address,
  type Hex,
} from "viem";
import { z } from "zod";
import {
  type SignedHeadWire,
  type VersionInventoryClient,
} from "../additions/version-inventory.js";
import {
  logMember,
  sameHash,
  type StreamLogAcceptance,
  type StreamLogHead,
  type StreamLogReplicationEvidence,
} from "./log-replication-evidence.js";

const hex = <T extends Hex>(digits: number) =>
  z.custom<T>(
    (v) =>
      typeof v === "string" && new RegExp(`^0x[0-9a-fA-F]{${digits}}$`).test(v),
  );
const hash = hex(64);
const address = hex(40);
const signature = hex(130);
const version = z
  .string()
  .regex(/^(0|[1-9][0-9]{0,15})$/)
  .refine((s) => Number.isSafeInteger(Number(s)));
const wireSlot = z.object({
  scope: z.string(),
  version,
  dataHash: hash,
  metadataHash: hash,
});
const acceptance = z.object({
  environment: z.object({
    origin: z.string(),
    chainId: version,
    registry: address,
  }),
  protocolVersion: z.literal(1),
  ownerAddress: address,
  lifetime: z.string(),
  attemptId: hash,
  control: wireSlot,
  members: z
    .array(wireSlot.extend({ predecessor: wireSlot }))
    .min(1)
    .max(2),
  cutover: z.object({ control: wireSlot, head: wireSlot }).optional(),
  writer: address,
  acceptedAt: z.number().int().nonnegative(),
  signature,
});
const disposition = z.object({
  kind: z.enum(["finalized", "history-only", "conflict"]),
  acceptanceHash: hash,
  control: wireSlot,
  blockNumber: version,
  blockHash: hash,
  signature,
});
const signedHeadSchemaParse = (wire: unknown) =>
  z
    .object({
      environment: z.object({
        origin: z.string(),
        chainId: version,
        registry: address,
      }),
      ownerAddress: address,
      head: wireSlot,
      attemptId: hash,
      acceptanceHash: hash,
      state: z.enum([
        "absent",
        "unreplicated",
        "accepted",
        "finalized",
        "history-only",
        "conflict",
      ]),
      issuedAt: z.number().int().nonnegative(),
      signature,
    })
    .parse(wire);
const slot = [
  { name: "scope", type: "string" },
  { name: "version", type: "uint256" },
  { name: "dataHash", type: "bytes32" },
  { name: "metadataHash", type: "bytes32" },
] as const;
const acceptanceTypes = {
  Slot: slot,
  Member: [...slot, { name: "predecessor", type: "Slot" }],
  ReplicationAcceptance: [
    { name: "origin", type: "string" },
    { name: "protocolVersion", type: "uint256" },
    { name: "ownerAddress", type: "address" },
    { name: "lifetime", type: "string" },
    { name: "attemptId", type: "bytes32" },
    { name: "control", type: "Slot" },
    { name: "members", type: "Member[]" },
    { name: "legacyControl", type: "Slot" },
    { name: "legacyHead", type: "Slot" },
    { name: "writer", type: "address" },
    { name: "acceptedAt", type: "uint256" },
  ],
} as const;
const dispositionTypes = {
  Slot: slot,
  ReplicationDisposition: [
    { name: "acceptanceHash", type: "bytes32" },
    { name: "kind", type: "string" },
    { name: "control", type: "Slot" },
    { name: "blockNumber", type: "uint256" },
    { name: "blockHash", type: "bytes32" },
  ],
} as const;

const headTypes = {
  Slot: slot,
  ReplicationHead: [
    { name: "origin", type: "string" },
    { name: "ownerAddress", type: "address" },
    { name: "head", type: "Slot" },
    { name: "attemptId", type: "bytes32" },
    { name: "acceptanceHash", type: "bytes32" },
    { name: "state", type: "string" },
    { name: "issuedAt", type: "uint256" },
  ],
} as const;

/**
 * The Gateway's request proofs allow 60 seconds of clock difference
 * (data-gateway docs/version-inventory.md). A signed head gets the same
 * allowance against this device's clock.
 */
export const HEAD_CLOCK_SKEW_MS = 60_000;

type WireSlot = z.infer<typeof wireSlot>;
type Acceptance = z.infer<typeof acceptance>;
const absent = {
  scope: "",
  version: "0",
  dataHash: zeroHash,
  metadataHash: zeroHash,
};
const typed = (row: WireSlot) => ({ ...row, version: BigInt(row.version) });
const identity = (row: WireSlot) => ({ ...row, position: Number(row.version) });
const abi = parseAbi([
  "function dataCommitment(address ownerAddress, string scope, uint256 version_) view returns (bytes32)",
]);

export interface StreamLogFinalityRpc {
  getChainId(): Promise<number>;
  getBlock(
    input: { blockTag: "finalized" } | { blockNumber: bigint },
  ): Promise<{
    number: bigint | null;
    hash: Hex | null;
  }>;
  readContract(input: {
    address: Hex;
    abi: typeof abi;
    functionName: "dataCommitment";
    args: [Hex, string, bigint];
    blockNumber: bigint;
  }): Promise<Hex>;
}

function controlOf(receipt: Acceptance) {
  return (
    receipt.members.find((row) => row.scope === receipt.lifetime) ??
    receipt.control
  );
}

function normalize(
  receipt: Acceptance,
  final: z.infer<typeof disposition> | null,
  environment: string,
): StreamLogAcceptance | undefined {
  const scope = `${receipt.lifetime}.~log`;
  const member = receipt.members.find((entry) => entry.scope === scope);
  if (
    !member ||
    member.predecessor.scope !== scope ||
    receipt.control.scope !== receipt.lifetime ||
    (final && !slotMatches(controlOf(receipt), final.control))
  )
    return undefined;
  return {
    environment,
    scope,
    owner: receipt.ownerAddress,
    position: Number(member.version),
    generation: Number(controlOf(receipt).version),
    attemptId: receipt.attemptId,
    writer: receipt.writer,
    acceptedAt: receipt.acceptedAt,
    predecessor:
      member.predecessor.version === "0" ? null : identity(member.predecessor),
    control: identity(receipt.control),
    members: receipt.members.map(identity),
    ...(receipt.cutover && {
      cutover: {
        control: identity(receipt.cutover.control),
        head: identity(receipt.cutover.head),
      },
    }),
    signature: receipt.signature,
    wire: { acceptance: receipt, disposition: final },
    ...(final && {
      disposition: {
        kind:
          final.kind === "history-only"
            ? ("history_only" as const)
            : final.kind,
        block: { number: Number(final.blockNumber), hash: final.blockHash },
        signature: final.signature,
      },
    }),
  };
}

const slotMatches = (a: WireSlot, b: WireSlot) =>
  a.scope === b.scope &&
  a.version === b.version &&
  sameHash(a.dataHash, b.dataHash) &&
  sameHash(a.metadataHash, b.metadataHash);

interface GatewayReceiptDeployment {
  readonly origin: string;
  readonly chainId: number;
  readonly registry: Address;
  readonly gatewayReceiptSigner: Address;
}

function createReceiptVerifier(input: GatewayReceiptDeployment) {
  if (
    !address.safeParse(input.gatewayReceiptSigner).success ||
    sameHash(input.gatewayReceiptSigner, zeroAddress)
  )
    throw new Error("A deployment-pinned Gateway receipt signer is required");
  const environment = `${input.origin}:${input.chainId}:${input.registry.toLowerCase()}`;
  const domain = {
    name: "Vana Data Portability",
    version: "1",
    chainId: input.chainId,
    verifyingContract: input.registry,
  } as const;

  async function authentic(candidate: StreamLogAcceptance) {
    try {
      const receipt = acceptance.parse(candidate.wire?.acceptance);
      const final = disposition.nullable().parse(candidate.wire?.disposition);
      if (
        receipt.environment.origin !== input.origin ||
        Number(receipt.environment.chainId) !== input.chainId ||
        !sameHash(receipt.environment.registry, input.registry) ||
        JSON.stringify(normalize(receipt, final, environment)) !==
          JSON.stringify(candidate)
      )
        return false;
      const signed = {
        domain,
        types: acceptanceTypes,
        primaryType: "ReplicationAcceptance" as const,
        message: {
          origin: receipt.environment.origin,
          protocolVersion: BigInt(receipt.protocolVersion),
          ownerAddress: receipt.ownerAddress,
          lifetime: receipt.lifetime,
          attemptId: receipt.attemptId,
          control: typed(receipt.control),
          members: receipt.members.map((row) => ({
            ...typed(row),
            predecessor: typed(row.predecessor),
          })),
          legacyControl: typed(receipt.cutover?.control ?? absent),
          legacyHead: typed(receipt.cutover?.head ?? absent),
          writer: receipt.writer,
          acceptedAt: BigInt(receipt.acceptedAt),
        },
      };
      if (
        !sameHash(
          await recoverTypedDataAddress({
            ...signed,
            signature: receipt.signature,
          }),
          input.gatewayReceiptSigner,
        )
      )
        return false;
      if (!final) return true;
      const acceptanceHash = hashTypedData(signed);
      if (!sameHash(final.acceptanceHash, acceptanceHash)) return false;
      return sameHash(
        await recoverTypedDataAddress({
          domain,
          types: dispositionTypes,
          primaryType: "ReplicationDisposition",
          message: {
            ...final,
            acceptanceHash,
            control: typed(final.control),
            blockNumber: BigInt(final.blockNumber),
          },
          signature: final.signature,
        }),
        input.gatewayReceiptSigner,
      );
    } catch {
      return false;
    }
  }

  const verifySuccessor: VerifyStreamLogSuccessor = async ({
    acceptance: wire,
    owner,
    legacyScope,
    lifetime,
  }) => {
    const parsed = acceptance.safeParse(wire);
    if (!parsed.success) return undefined;
    const receipt = parsed.data;
    const prior = parseScope(legacyScope);
    const successor = parseScope(lifetime);
    if (
      !prior ||
      (prior.kind === "stream" && prior.stream !== "~log") ||
      successor?.kind !== "control" ||
      prior.connector !== successor.connector
    )
      return undefined;
    const legacy =
      prior.kind === "control"
        ? legacyScope
        : legacyScope.slice(0, -".~log".length);
    const cutover = receipt.cutover;
    if (
      !cutover ||
      !sameHash(receipt.ownerAddress, owner) ||
      receipt.lifetime !== lifetime ||
      lifetime === legacy ||
      cutover.control.scope !== legacy ||
      cutover.control.version === "0" ||
      cutover.head.scope !== `${legacy}.~log` ||
      cutover.head.version === "0" ||
      !slotMatches(receipt.control, { ...absent, scope: lifetime }) ||
      receipt.members.length !== 2 ||
      !receipt.members.some((row) => row.scope === lifetime) ||
      !receipt.members.some((row) => row.scope === `${lifetime}.~log`) ||
      receipt.members.some(
        (row) =>
          row.version !== "1" ||
          !slotMatches(row.predecessor, { ...absent, scope: row.scope }),
      )
    )
      return undefined;
    const normalized = normalize(receipt, null, environment);
    return normalized && (await authentic(normalized)) ? normalized : undefined;
  };

  function headOf(wire: SignedHeadWire): StreamLogHead {
    return {
      owner: wire.ownerAddress,
      scope: wire.head.scope,
      position: Number(wire.head.version),
      dataHash: wire.head.dataHash,
      metadataHash: wire.head.metadataHash,
      attemptId: sameHash(wire.attemptId, zeroHash) ? null : wire.attemptId,
      state: wire.state,
      issuedAt: wire.issuedAt,
      wire,
    };
  }

  /** The head is signed by the pinned Gateway key in this deployment and was
   * issued no earlier than the request that asked for it, within the skew. */
  async function verifyHead(head: StreamLogHead, requestedAt: number) {
    try {
      const wire = signedHeadSchemaParse(head.wire);
      if (
        wire.environment.origin !== input.origin ||
        Number(wire.environment.chainId) !== input.chainId ||
        !sameHash(wire.environment.registry, input.registry) ||
        JSON.stringify({ ...headOf(wire), wire: undefined }) !==
          JSON.stringify({ ...head, wire: undefined }) ||
        head.issuedAt < requestedAt - HEAD_CLOCK_SKEW_MS ||
        head.issuedAt > Date.now() + HEAD_CLOCK_SKEW_MS
      )
        return false;
      return sameHash(
        await recoverTypedDataAddress({
          domain,
          types: headTypes,
          primaryType: "ReplicationHead",
          message: {
            origin: wire.environment.origin,
            ownerAddress: wire.ownerAddress,
            head: typed({ ...wire.head }),
            attemptId: wire.attemptId,
            acceptanceHash: wire.acceptanceHash,
            state: wire.state,
            issuedAt: BigInt(wire.issuedAt),
          },
          signature: wire.signature,
        }),
        input.gatewayReceiptSigner,
      );
    } catch {
      return false;
    }
  }

  return {
    environment,
    verifyReceipt: authentic,
    verifySuccessor,
    verifyHead,
    headOf,
  };
}

/** Bind the host's transport to deployment trust before it can enter LocalSync. */
export function pinGatewayStreamLogEvidence(
  gateway: {
    readonly url: string;
    readonly chainId: number;
    readonly contracts: { readonly dataRegistry: string };
  },
  gatewayReceiptSigner: Address | undefined,
  evidence: StreamLogReplicationEvidence | undefined,
): StreamLogReplicationEvidence | undefined {
  if (!gatewayReceiptSigner || !evidence) return undefined;
  const { environment, verifyReceipt, verifyHead } = createReceiptVerifier({
    origin: new URL(gateway.url).origin,
    chainId: gateway.chainId,
    registry: address.parse(gateway.contracts.dataRegistry),
    gatewayReceiptSigner,
  });
  return {
    ...evidence,
    environment,
    verifyReceipt,
    async readSlot(slot, attemptId, signal) {
      const result = await evidence.readSlot(slot, attemptId, signal);
      return result.kind === "receipt" && !(await verifyReceipt(result.receipt))
        ? { kind: "unknown" }
        : result;
    },
    async readHead(scope, signal) {
      const requestedAt = Date.now();
      const result = await evidence.readHead(scope, signal);
      return result.kind === "head" &&
        (result.head.scope !== scope ||
          !(await verifyHead(result.head, requestedAt)))
        ? { kind: "unknown" }
        : result;
    },
    async verifyFinality(receipt) {
      return (
        (await verifyReceipt(receipt)) &&
        (await evidence.verifyFinality(receipt))
      );
    },
  };
}

export function createGatewayStreamLogEvidence(
  input: GatewayReceiptDeployment & {
    readonly inventory: Pick<VersionInventoryClient, "page" | "signedHead">;
    /**
     * What makes a receipt final. A device checks the chain. `gateway-signed`
     * is for a reader that can reach only the Gateway and keeps nothing: it
     * takes the final decision the pinned Gateway key signed, and can never
     * prove that a slot is empty.
     */
    readonly finality: StreamLogFinalityRpc | "gateway-signed";
    readonly writerAuthority: StreamLogReplicationEvidence["writerAuthority"];
    readonly writer?: StreamLogReplicationEvidence["writer"];
    readonly custody?: StreamLogReplicationEvidence["custody"];
    readonly exactRunEvidence?: StreamLogReplicationEvidence["exactRunEvidence"];
  },
): StreamLogReplicationEvidence & {
  verifySuccessor: VerifyStreamLogSuccessor;
} {
  const { environment, verifyReceipt, verifySuccessor, verifyHead, headOf } =
    createReceiptVerifier(input);
  const rpc = input.finality === "gateway-signed" ? undefined : input.finality;
  const readCommitment = (
    rpc: StreamLogFinalityRpc,
    owner: Hex,
    scope: string,
    at: bigint,
    blockNumber: bigint,
  ) =>
    rpc.readContract({
      address: input.registry,
      abi,
      functionName: "dataCommitment",
      args: [owner, scope, at],
      blockNumber,
    });

  async function slotAbsent(owner: Hex, scope: string, position: number) {
    if (!rpc || (await rpc.getChainId()) !== input.chainId) return false;
    const block = await rpc.getBlock({ blockTag: "finalized" });
    if (block.number === null || !block.hash) return false;
    const value = await readCommitment(
      rpc,
      owner,
      scope,
      BigInt(position),
      block.number,
    );
    const recheck = await rpc.getBlock({ blockNumber: block.number });
    return sameHash(value, zeroHash) && recheck.hash === block.hash;
  }

  return {
    environment,
    verifyReceipt,
    verifySuccessor,
    writerAuthority: input.writerAuthority,
    writer: input.writer,
    exactRunEvidence: input.exactRunEvidence,
    custody: input.custody,
    async readSlot(target, attemptId, signal) {
      try {
        const { data } = await input.inventory.page(target.scope, {
          after: String(target.position - 1),
          limit: 1,
          signal,
        });
        if (
          data.scope !== target.scope ||
          !sameHash(data.ownerAddress, target.owner)
        )
          return { kind: "unknown" };
        const row = data.versions.find(
          (version) => Number(version.expectedVersion) === target.position,
        );
        const owner = address.parse(target.owner);
        if (!row)
          return (await slotAbsent(owner, target.scope, target.position))
            ? { kind: "absent" }
            : { kind: "unknown" };
        const receipt = normalize(
          acceptance.parse(row.acceptanceReceipt),
          disposition.nullable().parse(row.finalDisposition ?? null),
          environment,
        );
        const member = receipt && logMember(receipt, target, environment);
        if (
          !member ||
          !receipt ||
          !sameHash(member.dataHash, row.dataHash) ||
          !sameHash(member.metadataHash, row.metadataHash) ||
          !(await verifyReceipt(receipt))
        )
          return { kind: "unknown" };
        const retry =
          attemptId &&
          sameHash(receipt.attemptId, attemptId) &&
          row.status === "failed" &&
          !receipt.disposition &&
          (await slotAbsent(owner, target.scope, target.position));
        return {
          kind: "receipt",
          receipt,
          metadata: row.metadata,
          ...(retry && { retryable: true }),
        };
      } catch {
        return { kind: "unknown" };
      }
    },
    async readHead(scope, signal) {
      try {
        const requestedAt = Date.now();
        const head = headOf(await input.inventory.signedHead(scope, signal));
        return head.scope === scope && (await verifyHead(head, requestedAt))
          ? { kind: "head", head }
          : { kind: "unknown" };
      } catch {
        return { kind: "unknown" };
      }
    },
    async verifyFinality(candidate) {
      // This also checks the signature of the final decision.
      if (!(await verifyReceipt(candidate))) return false;
      if (!rpc) return candidate.disposition !== undefined;
      try {
        const receipt = acceptance.parse(candidate.wire?.acceptance);
        const claim = disposition.parse(candidate.wire?.disposition);
        if ((await rpc.getChainId()) !== input.chainId) return false;
        const blockNumber = BigInt(claim.blockNumber);
        const head = await rpc.getBlock({ blockTag: "finalized" });
        if (head.number === null || head.number < blockNumber) return false;
        const block = await rpc.getBlock({ blockNumber });
        if (
          !block.hash ||
          !sameHash(block.hash, claim.blockHash) ||
          block.number !== blockNumber
        )
          return false;
        const slots = [
          ...receipt.members,
          ...(receipt.control.version === "0" ? [] : [receipt.control]),
          ...(receipt.cutover
            ? [receipt.cutover.control, receipt.cutover.head]
            : []),
        ];
        const commitments = await Promise.all(
          slots.map(async (row) => {
            const actual = await readCommitment(
              rpc,
              receipt.ownerAddress,
              row.scope,
              BigInt(row.version),
              blockNumber,
            );
            const expected = keccak256(
              encodeAbiParameters(
                [{ type: "bytes32" }, { type: "bytes32" }],
                [row.dataHash, row.metadataHash],
              ),
            );
            return sameHash(actual, zeroHash)
              ? "absent"
              : sameHash(actual, expected)
                ? "match"
                : "conflict";
          }),
        );
        const confirmed =
          claim.kind === "conflict"
            ? commitments.includes("conflict")
            : commitments.every((fact) => fact === "match");
        return (
          confirmed && (await rpc.getBlock({ blockNumber })).hash === block.hash
        );
      } catch {
        return false;
      }
    },
  };
}
