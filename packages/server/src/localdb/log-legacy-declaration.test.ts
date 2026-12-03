import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { afterEach, expect, it } from "vitest";
import { keccak_256 } from "@noble/hashes/sha3";
import {
  digestSegment,
  encodeSegment,
  digestSnapshotPart,
  encodeSnapshotPart,
  deriveKeyCheck,
  type WireSegment,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { metadataHashFor } from "../../../core/src/localdb/publish.js";
import { compactLog } from "../../../core/src/localdb/log-compact.js";
import { openSpool } from "../../../core/src/localdb/log-spool.js";
import { readLogState } from "../../../core/src/localdb/log-state.js";
import {
  closeWorldDrivers,
  CONNECTION_ID,
  CONNECTOR,
  LOG,
  sName,
  world,
} from "./log-world.test-utils.js";
const directories: string[] = [];
afterEach(async () => {
  await closeWorldDrivers();
  for (const dir of directories.splice(0))
    rmSync(dir, { recursive: true, force: true });
});

async function makeLegacy(w: Awaited<ReturnType<typeof world>>) {
  const parts = new Map<string, { dataHash: `0x${string}`; bytes: number }>();
  const snapshots = [...(await w.segments()).values()].filter(
    (segment) => segment.snapshot !== null,
  );
  for (const part of (
    await Promise.all(snapshots.map((head) => w.snapshotParts(head)))
  ).flat()) {
    const clear = encodeSnapshotPart({ ...part, metadata: undefined });
    const digest = await digestSnapshotPart(async (b) => keccak_256(b), clear);
    await w.innerBlobs.put(`${LOG}/${digest.blobName}`, clear);
    // The fixture keeps decoded parts, so locate their original hash by encoding.
    const original = await digestSnapshotPart(
      async (b) => keccak_256(b),
      encodeSnapshotPart(part),
    );
    parts.set(original.dataHash, {
      dataHash: digest.dataHash,
      bytes: clear.length,
    });
  }
  const refs = new Map<number, { dataHash: `0x${string}`; bytes: number }>();
  for (const segment of [...(await w.segments()).values()].sort(
    (a, b) => a.position - b.position,
  )) {
    const legacy: WireSegment = {
      ...segment,
      metadata: undefined,
      refs: segment.refs.map((ref) => ({
        ...refs.get(ref.position)!,
        position: ref.position,
        ...(ref.removes === undefined ? {} : { removes: ref.removes }),
      })),
      snapshot: segment.snapshot
        ? {
            position: segment.snapshot.position,
            parts: segment.snapshot.parts.map((ref) =>
              parts.get(ref.dataHash)!,
            ),
          }
        : null,
    };
    const clear = encodeSegment(legacy);
    const digest = await digestSegment(async (b) => keccak_256(b), clear);
    await w.innerBlobs.put(`${LOG}/${digest.blobName}`, clear);
    refs.set(segment.position, {
      dataHash: digest.dataHash,
      bytes: clear.length,
    });
    w.gateway.versions.get(LOG)![segment.position - 1] = {
      dataHash: digest.dataHash,
      metadataHash: await metadataHashFor(
        LOG,
        new Date(segment.observedAt).toISOString(),
        clear.length,
        undefined,
      ),
    };
  }
}

it("bootstraps from an all-legacy retained log", async () => {
  const w = await world({ streams: 1 });
  const a = await w.device("a");
  await a.run("old", [{ stream: sName(0), id: "old" }]);
  await a.cycle();
  await makeLegacy(w);
  const reader = await w.device("reader");
  await reader.cycle();
  expect(await reader.records()).toEqual(['s0/old={"id":"old"}']);
});

it("catches up from a legacy prefix across the first declared publication", async () => {
  const w = await world({ streams: 1 });
  const a = await w.device("a");
  await a.run("old", [{ stream: sName(0), id: "old" }]);
  await a.cycle();
  await makeLegacy(w);
  const upgraded = await w.device("upgraded");
  await upgraded.cycle();
  await upgraded.run("new", [
    { stream: sName(0), id: "old" },
    { stream: sName(0), id: "new" },
  ]);
  await upgraded.cycle();
  const reader = await w.device("reader");
  await reader.cycle();
  expect(await reader.records()).toEqual(await upgraded.records());
  expect(await reader.records()).toHaveLength(2);
});

it("rejects an undeclared successor of a retained declared segment", async () => {
  const w = await world({ streams: 1 });
  const a = await w.device("a");
  await a.run("first", [{ stream: sName(0), id: "first" }]);
  await a.cycle();
  await a.run("second", [{ stream: sName(0), id: "second" }]);
  await a.cycle();
  const newest = (await w.segments()).get(2)!;
  const clear = encodeSegment({ ...newest, metadata: undefined });
  const digest = await digestSegment(async (b) => keccak_256(b), clear);
  await w.innerBlobs.put(`${LOG}/${digest.blobName}`, clear);
  w.gateway.replaceHead(LOG, {
    dataHash: digest.dataHash,
    metadataHash: await metadataHashFor(
      LOG,
      new Date(newest.observedAt).toISOString(),
      clear.length,
      undefined,
    ),
  });
  const reader = await w.device("reader");
  const result = await reader.sync.cycle();
  expect(result.connections.some((c) => c.error !== null)).toBe(true);
  expect(await reader.records()).toEqual([]);
});

it("loads an old snapshot reference in an entirely legacy prefix", async () => {
  const w = await world({ streams: 1 });
  const a = await w.device("a");
  await a.run("old", [{ stream: sName(0), id: "old" }]);
  await a.cycle();
  const spool = openSpool(a.db, CONNECTION_ID);
  try {
    const first = (await w.segments()).get(1)!;
    const plan = await compactLog(
      a.deps,
      {
        connectionId: CONNECTION_ID,
        connector: CONNECTOR,
        ns: "",
        generation: 1,
        keyCheck: await deriveKeyCheck(async () => new Uint8Array(32)),
        scope: LOG,
        log: await readLogState(a.deps, CONNECTION_ID),
      },
      spool,
    );
    for (const object of plan.objects)
      await w.innerBlobs.put(`${LOG}/${object.name}`, await object.read());
    const segment = {
      ...first,
      position: 2,
      base: 1,
      refs: [],
      snapshot: plan.snapshot,
      operations: [],
    };
    const clear = encodeSegment(segment);
    const digest = await digestSegment(async (b) => keccak_256(b), clear);
    await w.innerBlobs.put(`${LOG}/${digest.blobName}`, clear);
    w.gateway.write(LOG, {
      dataHash: digest.dataHash,
      metadataHash: await metadataHashFor(
        LOG,
        new Date(first.observedAt).toISOString(),
        clear.length,
        undefined,
      ),
    });
    await makeLegacy(w);
    const reader = await w.device("reader");
    await reader.cycle();
    expect(await reader.records()).toEqual(['s0/old={"id":"old"}']);
    await reader.run("upgrade", [
      { stream: sName(0), id: "old" },
      { stream: sName(0), id: "new" },
    ]);
    reader.gets.length = 0;
    await reader.sync.publishRun("upgrade");
    expect(reader.gets.some((key) => key.startsWith(`${LOG}/q-`))).toBe(true);
    const declaredHead = [...(await w.segments()).values()].sort(
      (a, b) => b.position - a.position,
    )[0]!;
    expect(declaredHead.metadata?.v).toBe(2);
    expect(
      declaredHead.snapshot?.parts.every(
        (part) => part.maxRunStamp !== undefined,
      ),
    ).toBe(true);
    expect(
      (await w.snapshotParts(declaredHead)).every(
        (part) => part.metadata?.v === 2,
      ),
    ).toBe(true);
  } finally {
    await spool.discard();
  }
});

it("persists the observed boundary across restart and rejects an undeclared compaction or rewind past it", async () => {
  const w = await world({ streams: 1 });
  const a = await w.device("a");
  await a.run("old", [{ stream: sName(0), id: "old" }]);
  await a.cycle();
  await makeLegacy(w);
  const dir = mkdtempSync(join(tmpdir(), "ps-boundary-"));
  directories.push(dir);
  const seen = await w.device("seen", { dbFile: join(dir, "seen.sqlite") });
  await seen.cycle();
  const upgraded = await w.device("upgraded");
  await upgraded.cycle();
  await upgraded.run("new", [
    { stream: sName(0), id: "old" },
    { stream: sName(0), id: "new" },
  ]);
  await upgraded.cycle();
  await seen.cycle();
  expect(
    await seen.db.query(
      "SELECT first_position FROM log_declaration_boundaries WHERE connection_id=?",
      [CONNECTION_ID],
    ),
  ).toEqual([{ first_position: 2 }]);
  const restarted = await seen.restart();
  expect(
    await restarted.db.query(
      "SELECT first_position FROM log_declaration_boundaries WHERE connection_id=?",
      [CONNECTION_ID],
    ),
  ).toEqual([{ first_position: 2 }]);
  const last = (await w.segments()).get(2)!;
  const clear = encodeSegment({
    ...last,
    position: 3,
    base: 2,
    refs: [],
    snapshot: null,
    metadata: undefined,
  });
  const digest = await digestSegment(async (b) => keccak_256(b), clear);
  await w.innerBlobs.put(`${LOG}/${digest.blobName}`, clear);
  w.gateway.write(LOG, {
    dataHash: digest.dataHash,
    metadataHash: await metadataHashFor(
      LOG,
      new Date(last.observedAt).toISOString(),
      clear.length,
      undefined,
    ),
  });
  const refused = await restarted.sync.cycle();
  expect(
    refused.connections.some((c) => c.error?.includes("undeclared successor")),
  ).toBe(true);
  w.gateway.versions.get(LOG)!.splice(1);
  const rewound = await restarted.sync.cycle();
  expect(
    rewound.connections.some((c) => c.error?.includes("rewound before")),
  ).toBe(true);
});

it("recovers lost legacy history through a newly declared replacement without changing row stamps", async () => {
  const w = await world({ streams: 1 });
  const a = await w.device("a");
  await a.run("old1", [{ stream: sName(0), id: "one" }]);
  await a.cycle();
  await a.run("old2", [
    { stream: sName(0), id: "one" },
    { stream: sName(0), id: "two" },
  ]);
  await a.cycle();
  await makeLegacy(w);
  const upgraded = await w.device("upgraded");
  await upgraded.cycle();
  const before = await upgraded.db.query(
    "SELECT record_key,stamp_o,stamp_r FROM records ORDER BY record_key",
  );
  w.gateway.versions.get(LOG)!.splice(1);
  await upgraded.cycle();
  expect(
    await upgraded.db.query(
      "SELECT record_key,stamp_o,stamp_r FROM records ORDER BY record_key",
    ),
  ).toEqual(before);
  const replacement = (await w.segments()).get(2)!;
  expect(replacement.metadata?.v).toBe(2);
  const fresh = await w.device("fresh");
  await fresh.cycle();
  expect(await fresh.records()).toEqual(await upgraded.records());
});

it("remembers a declared head even when a missing legacy predecessor interrupts its first load", async () => {
  const w = await world({ streams: 1 });
  const old = await w.device("old");
  await old.run("old", [{ stream: sName(0), id: "old" }]);
  await old.cycle();
  await makeLegacy(w);
  const upgraded = await w.device("upgraded");
  await upgraded.cycle();
  await upgraded.run("new", [
    { stream: sName(0), id: "old" },
    { stream: sName(0), id: "new" },
  ]);
  await upgraded.cycle();
  const head = (await w.segments()).get(2)!;
  const key = `${LOG}/s-${head.refs[0]!.dataHash.slice(2)}`;
  const saved = await w.innerBlobs.get(key);
  await w.innerBlobs.delete(key);
  const dir = mkdtempSync(join(tmpdir(), "ps-boundary-interrupt-"));
  directories.push(dir);
  const reader = await w.device("reader", {
    dbFile: join(dir, "reader.sqlite"),
  });
  const failed = await reader.sync.cycle();
  expect(failed.connections.some((c) => c.error !== null)).toBe(true);
  expect(
    await reader.db.query(
      "SELECT first_position FROM log_declaration_boundaries WHERE connection_id=?",
      [CONNECTION_ID],
    ),
  ).toEqual([{ first_position: 2 }]);
  await w.innerBlobs.put(key, saved!);
  const restarted = await reader.restart();
  const clear = encodeSegment({
    ...head,
    position: 3,
    base: 2,
    refs: [],
    snapshot: null,
    metadata: undefined,
  });
  const digest = await digestSegment(async (b) => keccak_256(b), clear);
  await w.innerBlobs.put(`${LOG}/${digest.blobName}`, clear);
  w.gateway.write(LOG, {
    dataHash: digest.dataHash,
    metadataHash: await metadataHashFor(
      LOG,
      new Date(head.observedAt).toISOString(),
      clear.length,
      undefined,
    ),
  });
  const refused = await restarted.sync.cycle();
  expect(
    refused.connections.some((c) => c.error?.includes("undeclared successor")),
  ).toBe(true);
});

it("latches a verified head before its own body fails and rejects a legacy rewind after restart", async () => {
  const w = await world({ streams: 1 });
  const old = await w.device("old");
  await old.run("old", [{ stream: sName(0), id: "old" }]);
  await old.cycle();
  await makeLegacy(w);
  const upgraded = await w.device("upgraded");
  await upgraded.cycle();
  await upgraded.run("new", [
    { stream: sName(0), id: "big", pad: 6 * 1024 * 1024 },
  ]);
  await upgraded.cycle();
  const [piece] = w.innerBlobs.keys().filter((k) => k.startsWith(`${LOG}/v-`));
  expect(piece).toBeDefined();
  await w.innerBlobs.delete(piece!);
  const dir = mkdtempSync(join(tmpdir(), "ps-boundary-body-"));
  directories.push(dir);
  const reader = await w.device("reader", {
    dbFile: join(dir, "reader.sqlite"),
  });
  const failed = await reader.sync.cycle();
  expect(
    failed.connections.some((c) => c.error?.includes("missing a piece")),
  ).toBe(true);
  expect(
    await reader.db.query(
      "SELECT first_position FROM log_declaration_boundaries WHERE connection_id=?",
      [CONNECTION_ID],
    ),
  ).toEqual([{ first_position: 2 }]);
  const restarted = await reader.restart();
  w.gateway.versions.get(LOG)!.splice(1);
  const rewind = await restarted.sync.cycle();
  expect(
    rewind.connections.some((c) => c.error?.includes("rewound before")),
  ).toBe(true);
}, 60000);
