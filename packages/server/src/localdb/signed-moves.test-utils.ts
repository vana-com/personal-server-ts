// The Gateway and Storage reads of sources that moved to record replication,
// over HTTP and signed like the real ones, from the fake moves of a test.
import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex, hashTypedData, zeroHash, type Hex } from "viem";
import type { privateKeyToAccount } from "viem/accounts";
import {
  TOMBSTONE_DATA_HASH,
  TOMBSTONE_METADATA_HASH,
  computeDataPointId,
} from "@opendatalabs/personal-server-ts-core/sync";
import type { StreamLogAcceptance } from "../../../core/src/localdb/log-replication-evidence.js";
import type { createFakeGateway } from "./fake-gateway.js";
import type { createFakeCutover } from "./replication-cutover-fixture.test-utils.js";

type Commitment = StreamLogAcceptance["members"][number];

const slotFields = [
  { name: "scope", type: "string" },
  { name: "version", type: "uint256" },
  { name: "dataHash", type: "bytes32" },
  { name: "metadataHash", type: "bytes32" },
] as const;

const absent = (scope: string): Commitment => ({
  scope,
  position: 0,
  dataHash: zeroHash,
  metadataHash: zeroHash,
});
const wire = ({ scope, position, dataHash, metadataHash }: Commitment) => ({
  scope,
  version: String(position),
  dataHash: dataHash as Hex,
  metadataHash: metadataHash as Hex,
});
const typed = (row: Commitment) => ({
  ...wire(row),
  version: BigInt(row.position),
});

export function createSignedMoves(options: {
  readonly moves: Omit<ReturnType<typeof createFakeCutover>, "cutover">;
  readonly cutover: ReturnType<typeof createFakeCutover>["cutover"];
  readonly gateway: ReturnType<typeof createFakeGateway>;
  readonly signer: ReturnType<typeof privateKeyToAccount>;
  readonly owner: Hex;
  /** The address it signs for. */
  readonly origin: () => string;
  readonly chainId: number;
  readonly registry: Hex;
}) {
  const { moves, gateway, signer, owner, chainId, registry } = options;
  const { replication, reads } = options.cutover;
  const domain = {
    name: "Vana Data Portability",
    version: "1",
    chainId,
    verifyingContract: registry,
  } as const;

  async function signedReceipt(receipt: StreamLogAcceptance) {
    const origin = options.origin();
    const { cutover, predecessor } = receipt;
    const attemptId = receipt.attemptId as Hex;
    const lifetime = receipt.scope.slice(0, -".~log".length);
    const control = { ...receipt.control, scope: lifetime };
    const members = receipt.members.map((row) => ({
      ...row,
      predecessor:
        row.scope === lifetime
          ? control
          : predecessor
            ? { ...predecessor, scope: row.scope }
            : absent(row.scope),
    }));
    const signed = {
      domain,
      types: {
        Slot: slotFields,
        Member: [...slotFields, { name: "predecessor", type: "Slot" }],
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
      },
      primaryType: "ReplicationAcceptance",
      message: {
        origin,
        protocolVersion: 1n,
        ownerAddress: owner,
        lifetime,
        attemptId,
        control: typed(control),
        members: members.map((row) => ({
          ...typed(row),
          predecessor: typed(row.predecessor),
        })),
        legacyControl: typed(cutover?.control ?? absent("")),
        legacyHead: typed(cutover?.head ?? absent("")),
        writer: receipt.writer as Hex,
        acceptedAt: BigInt(receipt.acceptedAt),
      },
    } as const;
    const acceptance = {
      environment: { origin, chainId: String(chainId), registry },
      protocolVersion: 1,
      ownerAddress: owner,
      lifetime,
      attemptId,
      control: wire(control),
      members: members.map((row) => ({
        ...wire(row),
        predecessor: wire(row.predecessor),
      })),
      ...(cutover && {
        cutover: { control: wire(cutover.control), head: wire(cutover.head) },
      }),
      writer: receipt.writer,
      acceptedAt: receipt.acceptedAt,
      signature: await signer.signTypedData(signed),
    };
    if (!receipt.disposition || moves.awaitingFinality.has(receipt.position))
      return { acceptance, disposition: null };
    const decided = {
      acceptanceHash: hashTypedData(signed),
      kind: receipt.disposition.kind.replace("_", "-"),
      control: members.find((row) => row.scope === lifetime) ?? control,
      blockNumber: BigInt(receipt.disposition.block.number),
      blockHash: `0x${"b1".repeat(32)}`,
    } as const;
    return {
      acceptance,
      disposition: {
        ...decided,
        control: wire(decided.control),
        blockNumber: String(decided.blockNumber),
        signature: await signer.signTypedData({
          domain,
          types: {
            Slot: slotFields,
            ReplicationDisposition: [
              { name: "acceptanceHash", type: "bytes32" },
              { name: "kind", type: "string" },
              { name: "control", type: "Slot" },
              { name: "blockNumber", type: "uint256" },
              { name: "blockHash", type: "bytes32" },
            ],
          },
          primaryType: "ReplicationDisposition",
          message: { ...decided, control: typed(decided.control) },
        }),
      },
    };
  }

  async function successor(scope: string) {
    const found = await reads.successor(scope);
    if (!found)
      return Response.json({ error: "no-successor" }, { status: 404 });
    const { acceptance } = await signedReceipt(found.acceptance);
    return Response.json({ lifetime: found.lifetime, acceptance });
  }

  async function versions(url: URL) {
    const scope = url.searchParams.get("scope")!;
    const after = Number(url.searchParams.get("after"));
    const limit = Number(url.searchParams.get("limit"));
    const rows = gateway.versions.get(scope) ?? [];
    const answered = await Promise.all(
      rows.slice(after, after + limit).map(async (row, index) => {
        const position = after + index + 1;
        const slot = { owner, scope, position, generation: 1 };
        const found = await replication.readSlot(slot);
        const signed =
          found.kind === "receipt"
            ? await signedReceipt(found.receipt)
            : undefined;
        return {
          expectedVersion: String(position),
          dataHash: row.dataHash,
          metadataHash: row.metadataHash,
          status: signed?.disposition ? "finalized" : "pending",
          addedAt: "2026-01-21T10:00:00.000Z",
          isTombstone:
            row.dataHash === TOMBSTONE_DATA_HASH &&
            row.metadataHash === TOMBSTONE_METADATA_HASH,
          ...(found.kind === "receipt" && { metadata: found.metadata }),
          acceptanceReceipt: signed?.acceptance ?? null,
          finalDisposition: signed?.disposition ?? null,
        };
      }),
    );
    const hasMore = rows.length > after + limit;
    const last = rows.at(-1);
    return Response.json({
      data: {
        dataPointId: computeDataPointId(owner, scope),
        ownerAddress: owner,
        scope,
        head: last
          ? {
              expectedVersion: String(rows.length),
              dataHash: last.dataHash,
              metadataHash: last.metadataHash,
              status: "pending",
              deletedAt: null,
            }
          : null,
        versions: answered,
      },
      pagination: {
        limit,
        hasMore,
        nextAfter: hasMore ? answered.at(-1)!.expectedVersion : null,
      },
    });
  }

  const objectsPath = `/v1/chains/${chainId}/replication-v1/${owner.toLowerCase()}/`;
  function object(path: string) {
    const [lifetimeKey, cipher] = path.split("/");
    for (const [name, bytes] of moves.objects) {
      const at = name.lastIndexOf("/");
      const lifetime = new TextEncoder().encode(name.slice(0, at));
      if (
        name.slice(at + 1) === `0x${cipher}` &&
        bytesToHex(sha256(lifetime)) === `0x${lifetimeKey}`
      )
        return new Response(bytes.slice());
    }
    return new Response(null, { status: 404 });
  }

  return {
    signerAddress: signer.address,
    /** The answer to a read of a moved source; undefined: it is another read. */
    async answer(url: URL): Promise<Response | undefined> {
      if (url.pathname.startsWith(objectsPath))
        return object(url.pathname.slice(objectsPath.length));
      const scope = url.searchParams.get("scope") ?? "";
      try {
        if (url.pathname === "/v1/replication/successor")
          return await successor(scope);
        if (/^\/v1\/data\/0x[0-9a-f]{64}\/versions$/.test(url.pathname))
          return await versions(url);
      } catch {
        return new Response(null, { status: 503 });
      }
      const server = /^\/v1\/servers\/(0x[0-9a-fA-F]{40})$/.exec(url.pathname);
      if (server)
        return Response.json({
          data: {
            ownerAddress: owner,
            serverAddress: server[1],
            revokedAt: moves.authority.revoked
              ? "2026-01-21T10:00:00.000Z"
              : null,
          },
        });
      return undefined;
    },
  };
}
