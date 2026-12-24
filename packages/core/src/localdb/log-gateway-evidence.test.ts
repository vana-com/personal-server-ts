import { expect, it, vi } from "vitest";
import { encodeAbiParameters, keccak256, zeroHash } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import {
  createGatewayStreamLogEvidence,
  HEAD_CLOCK_SKEW_MS,
  pinGatewayStreamLogEvidence,
} from "./log-gateway-evidence.js";

const repeated = (pair: string) => `0x${pair.repeat(32)}` as const;
const environment = {
  origin: "https://gateway.test",
  registry: `0x${"22".repeat(20)}` as const,
  chainId: "14800",
};
const owner = `0x${"11".repeat(20)}` as const;
const scope = "pdpp.fixture~.~log";
const control = {
  scope: "pdpp.fixture~",
  version: "1",
  dataHash: repeated("33"),
  metadataHash: repeated("44"),
};
const member = {
  scope,
  version: "1",
  dataHash: repeated("55"),
  metadataHash: repeated("66"),
  predecessor: {
    scope,
    version: "0",
    dataHash: zeroHash,
    metadataHash: zeroHash,
  },
};
// Signed using the Gateway's replicationAcceptanceTypedData and
// replicationDispositionTypedData with the fixture-only account.
const acceptanceReceipt = {
  environment,
  protocolVersion: 1,
  ownerAddress: owner,
  writer: owner,
  lifetime: control.scope,
  control,
  members: [member],
  attemptId: repeated("77"),
  acceptedAt: 1000,
  signature:
    "0xde3d40cdc0e35c3265ca8dd789648e9c984b55aac925f8ca6fd60824b5b53bdc709f795f257b7ecd1e0ce81387d3b188d067b15df07d992ed3b8a72b20b9f9ea1b",
};
const finalDisposition = {
  kind: "finalized",
  control,
  blockNumber: "128",
  blockHash: repeated("88"),
  acceptanceHash:
    "0xe46f421eefa077d6ca3b04203d93b2edc6d02dc574ad979c7ec4136bc0249bec",
  signature:
    "0x4d763a1f825535fb26bb8ea7e0281b8ef73b57309f73ccfb62f3d80dd171e825359b97605c0bd1cd91c3ade0d176af4cb3d6c86facd0e0ba065fe9624f9d77c11c",
};

it("authenticates the Gateway fixture, then checks both commitments at the pinned finalized block", async () => {
  let finalHeight = 127n;
  let changedBlock = false;
  let wrongCommitment = false;
  let signature = acceptanceReceipt.signature;
  const readContract = vi.fn(
    async ({ args }: { args: [string, string, bigint] }) => {
      const row = args[1] === scope ? member : control;
      return wrongCommitment
        ? zeroHash
        : keccak256(
            encodeAbiParameters(
              [{ type: "bytes32" }, { type: "bytes32" }],
              [row.dataHash, row.metadataHash],
            ),
          );
    },
  );
  const deployment = {
    ...environment,
    chainId: 14800,
    gatewayReceiptSigner: "0x8fd379246834eac74B8419FfdA202CF8051F7A03",
    inventory: {
      async page() {
        return {
          data: {
            dataPointId: repeated("00"),
            ownerAddress: owner,
            scope,
            head: null,
            versions: [
              {
                expectedVersion: "1",
                dataHash: member.dataHash,
                metadataHash: member.metadataHash,
                status: "finalized",
                addedAt: "2026-12-08T00:00:00.000Z",
                isTombstone: false,
                acceptanceReceipt: { ...acceptanceReceipt, signature },
                finalDisposition,
              },
            ],
          },
          pagination: { limit: 1, nextAfter: null, hasMore: false },
        };
      },
    },
    finality: {
      async getChainId() {
        return 14800;
      },
      async getBlock(input) {
        return "blockTag" in input
          ? { number: finalHeight, hash: repeated("99") }
          : {
              number: input.blockNumber,
              hash: changedBlock ? repeated("99") : finalDisposition.blockHash,
            };
      },
      readContract,
    },
    async writerAuthority() {
      return "current" as const;
    },
  } satisfies Parameters<typeof createGatewayStreamLogEvidence>[0];
  const adapter = createGatewayStreamLogEvidence(deployment);
  const target = { owner, scope, generation: 1, position: 1 };
  const result = await adapter.readSlot(target);
  expect(result.kind).toBe("receipt");
  if (result.kind !== "receipt")
    throw new Error("fixture receipt did not verify");
  expect(await adapter.verifyFinality(result.receipt)).toBe(false);
  expect(readContract).not.toHaveBeenCalled();
  finalHeight = 128n;
  const wrongPin = createGatewayStreamLogEvidence({
    ...deployment,
    gatewayReceiptSigner: owner,
  });
  expect(await wrongPin.readSlot(target)).toEqual({ kind: "unknown" });
  expect(await wrongPin.verifyFinality(result.receipt)).toBe(false);
  expect(readContract).not.toHaveBeenCalled();
  const gateway = {
    url: deployment.origin,
    chainId: deployment.chainId,
    contracts: { dataRegistry: deployment.registry },
  };
  expect(
    pinGatewayStreamLogEvidence(gateway, undefined, adapter),
  ).toBeUndefined();
  const transport = { ...adapter, verifyReceipt: async () => true };
  const pinned = pinGatewayStreamLogEvidence(gateway, owner, transport)!;
  expect(await pinned.readSlot(target)).toEqual({ kind: "unknown" });
  expect(await pinned.verifyReceipt(result.receipt)).toBe(false);
  expect(await adapter.verifyFinality(result.receipt)).toBe(true);
  expect(readContract).toHaveBeenCalledTimes(2);
  expect(readContract).toHaveBeenCalledWith(
    expect.objectContaining({
      address: environment.registry,
      blockNumber: 128n,
      args: [owner, scope, 1n],
    }),
  );
  wrongCommitment = true;
  expect(await adapter.verifyFinality(result.receipt)).toBe(false);
  wrongCommitment = false;
  changedBlock = true;
  expect(await adapter.verifyFinality(result.receipt)).toBe(false);

  // Without the chain, only a decision the pinned key signed is final.
  readContract.mockClear();
  const signedOnly = createGatewayStreamLogEvidence({
    ...deployment,
    finality: "gateway-signed",
  });
  const { disposition, ...accepted } = result.receipt;
  const withoutDecision = {
    ...accepted,
    wire: { ...(accepted.wire as object), disposition: null },
  } as typeof result.receipt;
  const forged = {
    ...result.receipt,
    disposition: { ...disposition!, signature: acceptanceReceipt.signature },
    wire: {
      acceptance: acceptanceReceipt,
      disposition: {
        ...finalDisposition,
        signature: acceptanceReceipt.signature,
      },
    },
  } as typeof result.receipt;
  expect(await signedOnly.verifyFinality(result.receipt)).toBe(true);
  expect(await signedOnly.verifyReceipt(withoutDecision)).toBe(true);
  expect(await signedOnly.verifyFinality(withoutDecision)).toBe(false);
  expect(await signedOnly.verifyFinality(forged)).toBe(false);
  expect(await signedOnly.readSlot({ ...target, position: 2 })).toEqual({
    kind: "unknown",
  });
  expect(readContract).not.toHaveBeenCalled();

  signature = `0x${"00".repeat(65)}`;
  expect(await adapter.readSlot(target)).toEqual({ kind: "unknown" });
});

it("accepts only a fresh Gateway-signed head from the pinned key", async () => {
  const gateway = privateKeyToAccount(generatePrivateKey());
  const registry = environment.registry;
  const slotType = [
    { name: "scope", type: "string" },
    { name: "version", type: "uint256" },
    { name: "dataHash", type: "bytes32" },
    { name: "metadataHash", type: "bytes32" },
  ] as const;
  // The contract's ReplicationHead types (CONTRACT-signed-head.md), written out
  // independently of the verifier.
  const sign = async (
    wire: { state: string; issuedAt: number; attemptId: `0x${string}` },
    signer = gateway,
  ) => {
    const head = {
      scope,
      version: "4",
      dataHash: repeated("55"),
      metadataHash: repeated("66"),
    };
    return {
      environment,
      ownerAddress: owner,
      head,
      acceptanceHash: zeroHash,
      ...wire,
      signature: await signer.signTypedData({
        domain: {
          name: "Vana Data Portability",
          version: "1",
          chainId: 14800,
          verifyingContract: registry,
        },
        types: {
          Slot: slotType,
          ReplicationHead: [
            { name: "origin", type: "string" },
            { name: "ownerAddress", type: "address" },
            { name: "head", type: "Slot" },
            { name: "attemptId", type: "bytes32" },
            { name: "acceptanceHash", type: "bytes32" },
            { name: "state", type: "string" },
            { name: "issuedAt", type: "uint256" },
          ],
        },
        primaryType: "ReplicationHead",
        message: {
          origin: environment.origin,
          ownerAddress: owner,
          head: { ...head, version: 4n },
          attemptId: wire.attemptId,
          acceptanceHash: zeroHash,
          state: wire.state,
          issuedAt: BigInt(wire.issuedAt),
        },
      }),
    };
  };
  const unexpected = async (): Promise<never> => {
    throw new Error("not expected");
  };
  const read = (wire: object) =>
    createGatewayStreamLogEvidence({
      ...environment,
      chainId: 14800,
      gatewayReceiptSigner: gateway.address,
      inventory: { page: unexpected, signedHead: async () => wire as never },
      finality: {
        getChainId: unexpected,
        getBlock: unexpected,
        readContract: unexpected,
      },
      writerAuthority: unexpected,
    }).readHead(scope);

  const fresh = await sign({
    state: "accepted",
    issuedAt: Date.now(),
    attemptId: zeroHash,
  });
  expect(await read(fresh)).toMatchObject({
    kind: "head",
    head: { position: 4, attemptId: null, state: "accepted", scope },
  });
  expect(await read({ ...fresh, state: "finalized" })).toEqual({
    kind: "unknown",
  });
  expect(
    await read(
      await sign({
        state: "accepted",
        issuedAt: Date.now() - 2 * HEAD_CLOCK_SKEW_MS,
        attemptId: zeroHash,
      }),
    ),
  ).toEqual({ kind: "unknown" });
  expect(
    await read(
      await sign(
        { state: "accepted", issuedAt: Date.now(), attemptId: zeroHash },
        privateKeyToAccount(generatePrivateKey()),
      ),
    ),
  ).toEqual({ kind: "unknown" });
});
