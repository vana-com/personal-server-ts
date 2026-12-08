import { bytesToHex } from "@noble/hashes/utils";
import { keccak_256 } from "@noble/hashes/sha3";
import { sha256 } from "@noble/hashes/sha2";
import {
  bodyPieceBlobName,
  digestSegment,
  encodeSegment,
  type SegmentRef,
  type WireSegment,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { afterEach, expect, it } from "vitest";
import type { SqlDriver } from "../../../core/src/localdb/driver.js";
import {
  compactLog,
  type CompactionPlan,
} from "../../../core/src/localdb/log-compact.js";
import { openSpool } from "../../../core/src/localdb/log-spool.js";
import { readLogState } from "../../../core/src/localdb/log-state.js";
import {
  assertStreamLogDeclaration,
  snapshotPartDeclaration,
  streamLogMetadataHash,
  streamLogRunStamps,
  streamLogRunStampsDigest,
  type StreamLogDeclaration,
} from "../../../core/src/stream-sync/log-metadata.js";
import {
  closeWorldDrivers,
  CONNECTION_ID,
  CONNECTOR,
  idHash,
  LOG,
  sName,
  tempDbFile,
  world,
} from "./log-world.test-utils.js";

afterEach(closeWorldDrivers);

const bodyA = '{"id":"one","n":0}';
const bodyB = '{"id":"one","n":3}';
const encoder = new TextEncoder();

async function publishFixtureSegment(
  fixture: Awaited<ReturnType<typeof world>>,
  segment: WireSegment,
  replace: boolean,
): Promise<SegmentRef> {
  const copiedMax = Math.max(
    0,
    ...(segment.snapshot?.parts ?? []).map((part) => {
      const declaration = snapshotPartDeclaration(part);
      if (!declaration)
        throw new Error("fixture snapshot must have a declaration");
      return declaration.maxRunStamp;
    }),
  );
  const stamps = streamLogRunStamps(segment.operations);
  const metadata: StreamLogDeclaration = {
    v: 2,
    scope: LOG,
    collectedAt: new Date(segment.observedAt).toISOString(),
    maxRunStamp: Math.max(stamps.at(-1) ?? 0, copiedMax),
    runStampsDigest: streamLogRunStampsDigest(stamps),
  };
  assertStreamLogDeclaration(metadata, LOG, segment.operations, copiedMax);
  const bytes = encodeSegment({ ...segment, metadata });
  const { dataHash, blobName } = await digestSegment(
    async (clear) => keccak_256(clear),
    bytes,
  );
  const metadataHash = await streamLogMetadataHash({
    ...metadata,
    sizeBytes: bytes.length,
  });
  await fixture.innerBlobs.put(`${LOG}/${blobName}`, bytes);
  if (replace) fixture.gateway.replaceHead(LOG, { dataHash, metadataHash });
  else fixture.gateway.write(LOG, { dataHash, metadataHash });
  return {
    declared: true,
    position: segment.position,
    dataHash,
    bytes: bytes.length,
    removes: false,
  };
}

async function installedBody(
  db: Pick<SqlDriver, "query">,
): Promise<string | null> {
  const [record] = await db.query<{ body: string }>(
    "SELECT body FROM records WHERE connection_id = ? AND stream = ? AND pk_hash = ?",
    [CONNECTION_ID, sName(0), await idHash("one")],
  );
  return record?.body ?? null;
}

it.each([false, true])(
  "preserves the ordered apply winner when compaction sees a historical BOM: %s",
  async (bom) => {
    const fixture = await world({ streams: 1 });
    const donor = await fixture.device("template");
    // Use a real writer to create the control, published declaration and stream shape.
    await donor.run("cloned-run", [{ stream: sName(0), id: "one" }], {
      full: false,
      observedAt: 2000,
    });
    await donor.cycle();
    const template = (await fixture.segments()).get(1);
    const observed = template?.operations.find((op) => op.kind === "upsert");
    if (!template || !observed || observed.kind !== "upsert") {
      throw new Error("fixture needs the ordinary first upsert");
    }
    const { value: _templateValue, ...observation } = observed;
    const rawBodyA = encoder.encode(bom ? `\uFEFF${bodyA}` : bodyA);
    const piece = `0x${bytesToHex(keccak_256(rawBodyA))}` as const;
    const bodySha256 = bytesToHex(sha256(rawBodyA));
    expect(bodySha256).toBe(
      bom
        ? "fab8e17a5e34759a1aa8c15c5dd480199e4ed950c57186d11a08a464c7942e3d"
        : "53444ead89fd561589db337788d9ea918ef0f6b6b41917853270a3337f51d096",
    );
    await fixture.innerBlobs.put(
      `${LOG}/${bodyPieceBlobName(piece)}`,
      rawBodyA,
    );
    const firstRef = await publishFixtureSegment(
      fixture,
      {
        ...template,
        operations: [
          {
            ...observation,
            kind: "upsert-ref",
            body: {
              sha256: bodySha256,
              bytes: rawBodyA.length,
              pieces: [piece],
            },
          },
        ],
      },
      true,
    );

    const direct = await fixture.device("ordered", {
      dbFile: tempDbFile(),
      keyedFirstLoad: false,
    });
    await direct.cycle();
    expect(await direct.position()).toBe(1);
    expect(await installedBody(direct.db)).toBe(bodyA);

    await publishFixtureSegment(
      fixture,
      {
        ...template,
        position: 2,
        refs: [firstRef],
        operations: [{ ...observed, value: { id: "one", n: 3 } }],
      },
      false,
    );
    await direct.cycle();
    expect(await direct.position()).toBe(2);
    expect(await installedBody(direct.db)).toBe(bodyB);
    const log = await readLogState(direct.deps, CONNECTION_ID);
    expect(log.position).toBe(2);
    expect(log.refs.map((ref) => ref.position)).toEqual([1, 2]);

    const spool = openSpool(direct.db, CONNECTION_ID);
    let snapshot: CompactionPlan["snapshot"];
    try {
      const plan = await compactLog(
        direct.deps,
        {
          connectionId: CONNECTION_ID,
          connector: CONNECTOR,
          ns: "",
          generation: template.generation,
          keyCheck: template.keyCheck,
          scope: LOG,
          log,
        },
        spool,
      );
      for (const object of plan.objects) {
        await fixture.innerBlobs.put(
          `${LOG}/${object.name}`,
          await object.read(),
        );
      }
      snapshot = plan.snapshot;
    } finally {
      await spool.discard();
    }

    expect(snapshot.parts).toHaveLength(1);
    const partKey = `${LOG}/q-${snapshot.parts[0]!.dataHash.slice(2)}`;
    const partBytes = await fixture.innerBlobs.get(partKey);
    if (!partBytes) throw new Error("fixture snapshot was not uploaded");
    const head = {
      ...template,
      position: 3,
      base: 2,
      snapshot,
      refs: [],
      operations: [
        {
          ...observed,
          pkHash: await idHash("independent-tail"),
          value: { id: "independent-tail" },
        },
      ],
    };
    const headRef = await publishFixtureSegment(fixture, head, false);
    await direct.cycle();
    expect(await direct.position()).toBe(3);

    const joining = await fixture.device("snapshot", {
      dbFile: tempDbFile(),
      keyedFirstLoad: false,
      progressiveFirstLoad: true,
    });
    expect(fixture.innerBlobs.delete(partKey)).toBe(true);
    await joining.sync.cycle();
    expect(await joining.position()).toBe(0);
    expect(await installedBody(joining.db)).toBeNull();

    await fixture.innerBlobs.put(partKey, partBytes);
    const recovered = await joining.restart();
    const report = await recovered.sync.cycle();
    expect(report.connections).toHaveLength(1);
    expect(report.connections[0]?.error).toBeNull();
    const reopenedDirect = await direct.restart();
    const reopenedJoined = await joining.restart();
    for (const peer of [reopenedDirect, reopenedJoined]) {
      const installed = await readLogState(peer.deps, CONNECTION_ID);
      expect(installed.position).toBe(3);
      expect(installed.refs.at(-1)?.dataHash).toBe(headRef.dataHash);
      const hash = await idHash("independent-tail");
      const [tail] = await peer.db.query<{ body: string }>(
        "SELECT body FROM records WHERE connection_id = ? AND stream = ? AND pk_hash = ?",
        [CONNECTION_ID, sName(0), hash],
      );
      expect(tail?.body).toBe('{"id":"independent-tail"}');
    }
    expect(await installedBody(reopenedDirect.db)).toBe(bodyB);
    expect(await installedBody(reopenedJoined.db)).toBe(bodyB);
  },
);
