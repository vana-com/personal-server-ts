import { expect, it, vi } from "vitest";
import { zeroHash } from "viem";
import { ServerConfigSchema } from "../schemas/server-config.js";
import { createGatewayReplicationCutover } from "./log-cutover-host.js";
import { createGatewayCutoverReads } from "./log-cutover-reads.js";
import { streamLogMetadataHash } from "../stream-sync/log-metadata.js";

const ownerAddress = `0x${"a1".repeat(20)}` as const;
const scope = "pdpp.fixture~.~log";
const origin = "https://gateway.example";
const metadata = {
  v: 2 as const,
  scope,
  collectedAt: "2026-12-08T00:00:00.000Z",
  maxRunStamp: 0,
  runStampsDigest: zeroHash,
  sizeBytes: 12,
};

it("repairs a finalized v2 basis using its exact tuple and rereads the current basis", async () => {
  const metadataHash = await streamLogMetadataHash(metadata);
  const base = {
    scope,
    version: "3",
    dataHash: zeroHash,
    metadataHash,
    metadata: null,
    finalized: true,
    blockNumber: 42,
    observedAt: "2026-12-08T00:00:01.000Z",
  };
  const signRequest = vi.fn(async () => "signed");
  const replies = [
    base,
    { kind: "metadata", metadata, winner: {} },
    { ...base, version: "4", metadata },
  ];
  const fetcher = vi.fn<typeof fetch>(async () =>
    Response.json(replies.shift()),
  );
  const reads = createGatewayCutoverReads({
    origin,
    ownerAddress,
    requestSigner: { signRequest },
    fetch: fetcher,
    verifySuccessor: async () => undefined,
  });
  const basis = await reads.legacyBasis(scope);
  expect(basis).toMatchObject({ position: 3, metadata: null });
  await expect(
    reads.repairLegacyBasis(basis!, { ...metadata, sizeBytes: 13 }),
  ).rejects.toThrow("metadata does not match");
  expect(fetcher).toHaveBeenCalledTimes(1);
  await expect(
    reads.repairLegacyBasis(basis!, metadata),
  ).resolves.toMatchObject({
    position: 4,
  });
  expect(signRequest).toHaveBeenCalledTimes(3);
  expect(signRequest).toHaveBeenNthCalledWith(
    1,
    expect.objectContaining({
      aud: origin,
      method: "GET",
      uri: `/v1/replication/legacy-basis?${new URLSearchParams({ ownerAddress, scope })}`,
    }),
  );
  expect(signRequest).toHaveBeenNthCalledWith(
    2,
    expect.objectContaining({
      method: "POST",
      uri: expect.stringMatching(
        /\/versions\?user=.+&scope=.+&version=3&dataHash=.+&metadataHash=/,
      ),
      body: new TextEncoder().encode(JSON.stringify({ metadata })),
    }),
  );
});

it("only treats the contract's no-successor response as absence", async () => {
  const fetcher = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(
      Response.json({ error: "no-successor" }, { status: 404 }),
    )
    .mockResolvedValueOnce(
      Response.json({ error: "Not found" }, { status: 404 }),
    )
    .mockResolvedValueOnce(
      Response.json({
        lifetime: "pdpp.fixture~0123456789abcdef",
        acceptance: {},
      }),
    );
  const reads = createGatewayCutoverReads({
    origin,
    ownerAddress,
    requestSigner: {
      async signRequest() {
        return "signed";
      },
    },
    fetch: fetcher,
    verifySuccessor: async () => undefined,
  });
  await expect(reads.successor(scope)).resolves.toBeNull();
  await expect(reads.successor(scope)).rejects.toThrow("404");
  await expect(reads.successor(scope)).rejects.toThrow(
    "Unverified replication successor",
  );
});

it("refuses a host custody route that differs from the Storage erase path", () => {
  const gateway = ServerConfigSchema.parse({}).gateway;
  const cutover = createGatewayReplicationCutover({
    gateway,
    gatewayReceiptSigner: ownerAddress,
    owner: ownerAddress,
    writer: ownerAddress,
    requestSigner: { signRequest: async () => "signed" },
    signer: { signAddData: async () => "0x00" },
    gatewayClient: { getServer: async () => null },
    host: {
      protocolProof: async () => "0x00",
      custody: () => ({
        storagePath: "/wrong-lifetime",
        create: async () => {},
        get: async () => null,
      }),
    },
  });
  expect(cutover).toBeDefined();
  expect(() => cutover!.replication.custody!(scope)).toThrow(
    "Replication custody path differs from the Storage erase target",
  );
});
