import { afterEach, expect, it } from "vitest";
import {
  digestSegment,
  encodeSegment,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { keccak_256 } from "@noble/hashes/sha3";
import {
  streamLogMetadataHash,
  streamLogRunStampsDigest,
  snapshotPartDeclaration,
} from "../../../core/src/stream-sync/log-metadata.js";
import {
  closeWorldDrivers,
  LOG,
  sName,
  world,
} from "./log-world.test-utils.js";

afterEach(closeWorldDrivers);
for (const mutation of [
  "NoReader",
  "Ciphertext",
  "extra declaration",
  "wrong metadata hash",
] as const) {
  it(`${mutation}: the reader rejects before materializing a mismatched stream-log publication`, async () => {
    const w = await world({ streams: 1 });
    const producer = await w.device("producer");
    await producer.run("run", [{ stream: sName(0), id: "private" }]);
    await producer.cycle();
    if (mutation === "NoReader") {
      await producer.run("successor", [{ stream: sName(0), id: "successor" }]);
      await producer.cycle();
    }
    const original = (await w.segments()).get(mutation === "NoReader" ? 2 : 1)!;
    expect(original.metadata?.maxRunStamp).toBeGreaterThan(0);
    const segment = {
      ...original,
      metadata:
        mutation === "NoReader"
          ? undefined
          : {
              ...original.metadata!,
              maxRunStamp:
                mutation === "Ciphertext"
                  ? 0
                  : mutation === "extra declaration"
                    ? 999999
                    : original.metadata!.maxRunStamp,
              runStampsDigest:
                mutation === "Ciphertext"
                  ? streamLogRunStampsDigest([])
                  : original.metadata!.runStampsDigest,
            },
    };
    const bytes = encodeSegment(segment);
    const { dataHash, blobName } = await digestSegment(
      async (b) => keccak_256(b),
      bytes,
    );
    await w.innerBlobs.put(`${LOG}/${blobName}`, bytes);
    const metadataHash = segment.metadata
      ? await streamLogMetadataHash({
          ...segment.metadata,
          sizeBytes: bytes.length,
        })
      : `0x${"ab".repeat(32)}`;
    w.gateway.replaceHead(LOG, {
      dataHash,
      metadataHash:
        mutation === "wrong metadata hash"
          ? `0x${"cd".repeat(32)}`
          : metadataHash,
    });
    const reader = await w.device("reader");
    const result = await reader.sync.cycle();
    expect(result.connections.some((c) => c.error !== null)).toBe(true);
    expect(await reader.records()).toEqual([]);
    expect(await reader.position()).toBe(0);
  });
}

it("a snapshot copy matches both its entries and the declaration authenticated by its enclosing reference", async () => {
  const { compactLog } =
    await import("../../../core/src/localdb/log-compact.js");
  const { openSpool } = await import("../../../core/src/localdb/log-spool.js");
  const { readLogState, fetchWireSnapshotPart } =
    await import("../../../core/src/localdb/log-apply.js");
  const {
    deriveKeyCheck,
    decodeSnapshotPart,
    encodeSnapshotPart,
    digestSnapshotPart,
  } = await import("@opendatalabs/personal-server-ts-stream-sync");
  const { CONNECTION_ID, CONNECTOR } =
    await import("./log-world.test-utils.js");
  const w = await world({ streams: 1 });
  const a = await w.device("a");
  await a.run("run", [{ stream: sName(0), id: "copy" }]);
  await a.cycle();
  const context = {
    connector: CONNECTOR,
    ns: "",
    keyCheck: await deriveKeyCheck(async () => new Uint8Array(32)),
  };
  const spool = openSpool(a.db, CONNECTION_ID);
  try {
    const plan = await compactLog(
      a.deps,
      {
        ...context,
        connectionId: CONNECTION_ID,
        generation: 1,
        scope: LOG,
        log: await readLogState(a.deps, CONNECTION_ID),
      },
      spool,
    );
    for (const object of plan.objects)
      await w.innerBlobs.put(`${LOG}/${object.name}`, await object.read());
    const ref = plan.snapshot.parts[0]!;
    const part = await fetchWireSnapshotPart(
      a.deps,
      LOG,
      context,
      ref,
      plan.snapshot.position,
    );
    expect(part.metadata).toMatchObject(snapshotPartDeclaration(ref)!);
    expect(ref.maxRunStamp).toBeGreaterThan(0);
    await expect(
      fetchWireSnapshotPart(
        a.deps,
        LOG,
        context,
        {
          ...ref,
          maxRunStamp: 0,
          runStampsDigest: streamLogRunStampsDigest([]),
        },
        plan.snapshot.position,
      ),
    ).rejects.toThrow("enclosing declaration");
    const decoded = decodeSnapshotPart(
      await plan.objects
        .find((o) => o.name.endsWith(ref.dataHash.slice(2)))!
        .read(),
    );
    if (decoded.kind !== "ok") throw new Error("invalid fixture");
    const clear = encodeSnapshotPart({
      ...decoded.part,
      metadata: {
        ...decoded.part.metadata!,
        maxRunStamp: 0,
        runStampsDigest: streamLogRunStampsDigest([]),
      },
    });
    const forged = await digestSnapshotPart(
      async (bytes) => keccak_256(bytes),
      clear,
    );
    await w.innerBlobs.put(`${LOG}/${forged.blobName}`, clear);
    await expect(
      fetchWireSnapshotPart(
        a.deps,
        LOG,
        context,
        {
          ...ref,
          dataHash: forged.dataHash,
          bytes: clear.length,
          maxRunStamp: 0,
          runStampsDigest: streamLogRunStampsDigest([]),
        },
        plan.snapshot.position,
      ),
    ).rejects.toThrow("payload stamps");
  } finally {
    await spool.discard();
  }
});
