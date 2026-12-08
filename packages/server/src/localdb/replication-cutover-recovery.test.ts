import { verifyLegacyCutoverBasis } from "../../../core/src/localdb/log-cutover-basis.js";
import { createGatewayCutoverReads } from "../../../core/src/localdb/log-cutover-reads.js";
import { createGatewayStreamLogEvidence } from "../../../core/src/localdb/log-gateway-evidence.js";
import { afterEach, expect, it, vi } from "vitest";
import { zeroHash } from "viem";
import {
  readAttempt,
  receiptMatchesAttempt,
  retainAttempt,
} from "../../../core/src/localdb/log-attempt.js";
import { openSpool } from "../../../core/src/localdb/log-spool.js";
import type { StreamLogAttempt } from "../../../core/src/localdb/log-replication-evidence.js";
import {
  closeWorldDrivers,
  CONTROL,
  LOG,
  OWNER,
  tempDbFile,
  world,
} from "./log-world.test-utils.js";

afterEach(closeWorldDrivers);

it("reopens the exact retained genesis of a successor after acceptance and before activation", async () => {
  const w = await world({ streams: 1 });
  const device = await w.device("writer", { dbFile: tempDbFile() });
  const successor = "pdpp.fixture~0123456789abcdef";
  const scope = `${successor}.~log`;
  const dataHash = `0x${"11".repeat(32)}` as const;
  const metadataHash = `0x${"22".repeat(32)}` as const;
  const attempt: StreamLogAttempt = {
    owner: OWNER,
    scope,
    generation: 1,
    position: 1,
    attemptId: `0x${"33".repeat(32)}`,
    predecessor: null,
    suppressionCount: 0,
    control: {
      scope: successor,
      position: 0,
      dataHash: zeroHash,
      metadataHash: zeroHash,
    },
    cutover: {
      control: { scope: CONTROL, position: 1, dataHash, metadataHash },
      head: { scope: LOG, position: 1, dataHash, metadataHash },
    },
    request: {
      ownerAddress: OWNER,
      requires: [],
      rows: [successor, scope].map((scope) => ({
        scope,
        expectedVersion: "1",
        dataHash,
        metadataHash,
        signature: "0x01",
      })),
    },
  };
  const spool = openSpool(device.db, CONTROL);
  await spool.add("sealed-genesis", Uint8Array.of(1, 2, 3));
  await retainAttempt(device.db, CONTROL, attempt, spool.objects(), []);
  await spool.discard();
  for (const row of attempt.request.rows) w.gateway.write(row.scope, row);

  const reopened = await device.restart();
  const retained = await readAttempt(reopened.db, CONTROL);
  expect(retained).toEqual(attempt);

  const slot = (commitment: StreamLogAttempt["control"]) => ({
    scope: commitment.scope,
    version: String(commitment.position),
    dataHash: commitment.dataHash,
    metadataHash: commitment.metadataHash,
  });
  const origin = "https://gateway.test";
  const chainId = 14800;
  const registry = `0x${"22".repeat(20)}` as const;
  // Signed with replicationAcceptanceTypedData from the Gateway cutover branch.
  const acceptance = {
    environment: { origin, chainId: String(chainId), registry },
    protocolVersion: 1,
    ownerAddress: OWNER,
    writer: OWNER,
    lifetime: successor,
    attemptId: attempt.attemptId,
    acceptedAt: 1000,
    control: slot(attempt.control),
    members: attempt.request.rows.map((row) => ({
      scope: row.scope,
      version: row.expectedVersion,
      dataHash: row.dataHash,
      metadataHash: row.metadataHash,
      predecessor: slot({ ...attempt.control, scope: row.scope }),
    })),
    cutover: {
      control: slot(attempt.cutover!.control),
      head: slot(attempt.cutover!.head),
    },
    signature:
      "0x33a3e7e5875f2f7a74ccfc649bb8079ced7606ca9ff93016ef1cc49576a5ccf95703e19b3a3363432911bcdaccb689ddd6837a1c856cc4199c007302994293fd1c",
  };
  const unexpected = async (): Promise<never> => {
    throw new Error("no RPC expected");
  };
  const evidence = createGatewayStreamLogEvidence({
    origin,
    chainId,
    registry,
    gatewayReceiptSigner: "0x8fd379246834eac74B8419FfdA202CF8051F7A03",
    inventory: { page: unexpected },
    rpc: {
      getChainId: unexpected,
      getBlock: unexpected,
      readContract: unexpected,
    },
    writerAuthority: unexpected,
  });
  const reads = createGatewayCutoverReads({
    origin,
    ownerAddress: OWNER,
    requestSigner: {
      async signRequest() {
        return "signed";
      },
    },
    verifySuccessor: evidence.verifySuccessor,
    fetch: async () => Response.json({ lifetime: successor, acceptance }),
  });
  const recovered = await reads.successor(LOG);
  expect(recovered?.lifetime).toBe(successor);
  expect(receiptMatchesAttempt(recovered!.acceptance, retained!)).toBe(true);
  await expect(reads.successor("pdpp.other~.~log")).rejects.toThrow(
    "Unverified replication successor",
  );
  await expect(
    evidence.verifySuccessor({
      owner: OWNER,
      legacyScope: LOG,
      lifetime: successor,
      acceptance: {
        ...acceptance,
        cutover: {
          ...acceptance.cutover,
          head: { ...acceptance.cutover.head, metadataHash: zeroHash },
        },
      },
    }),
  ).resolves.toBeUndefined();
  expect(w.gateway.rowsOf(scope)).toBe(1);
});

it("repairs missing v2 basis metadata from the locally verified legacy head and leaves unsent rows pending", async () => {
  const w = await world({ streams: 1 });
  const device = await w.device("writer");
  await device.run("saved", [{ stream: "s0", id: "published" }]);
  await device.cycle();
  await device.run("pending", [{ stream: "s0", id: "local-only" }], {
    full: false,
  });
  const row = w.gateway.versions.get(LOG)![0]!;
  const control = w.gateway.versions.get(CONTROL)![0]!;
  const basis = (scope: string, version: number, row: typeof control) => ({
    scope,
    position: version,
    dataHash: row.dataHash,
    metadataHash: row.metadataHash,
    metadata: null,
    finalized: true,
    blockNumber: 42,
    observedAt: "2026-12-08T00:00:00.000Z",
  });
  const read = vi.fn(async (scope: string) =>
    scope === CONTROL ? basis(CONTROL, 1, control) : basis(LOG, 1, row),
  );
  const repair = vi.fn(async (head, metadata) => ({ ...head, metadata }));
  const reads = { legacyBasis: read, repairLegacyBasis: repair };
  await expect(
    verifyLegacyCutoverBasis(device.deps, CONTROL, reads),
  ).resolves.toMatchObject({
    kind: "verified",
    cutover: {
      control: { scope: CONTROL, position: 1 },
      head: {
        scope: LOG,
        position: 1,
        dataHash: row.dataHash,
        metadataHash: row.metadataHash,
      },
    },
  });
  expect(repair).toHaveBeenCalledOnce();
  expect(repair.mock.calls[0]![1]).toMatchObject({ v: 2, scope: LOG });
  expect(await device.records()).toContain('s0/local-only={"id":"local-only"}');
  expect(w.gateway.rowsOf(LOG)).toBe(1);

  repair.mockImplementation(async (head, metadata) => ({
    ...head,
    position: 2,
    metadata,
  }));
  await expect(
    verifyLegacyCutoverBasis(device.deps, CONTROL, reads),
  ).resolves.toEqual({
    kind: "retry",
    code: "legacy-head-moved",
  });
});
