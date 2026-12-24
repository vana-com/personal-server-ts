import { createStreamSyncKeyPorts } from "../../../core/src/stream-sync/crypto.js";
import { publishLog } from "../../../core/src/localdb/log-publish.js";
import { decodeSegment } from "@opendatalabs/personal-server-ts-stream-sync";
import { afterEach, describe, expect, it } from "vitest";
import { nodeStreamCrypto } from "../stream-sync/node-stream-crypto.js";
import {
  closeWorldDrivers,
  CONNECTION_ID,
  LOG,
  sName,
  world,
} from "./log-world.test-utils.js";

const MiB = 1024 * 1024;
const stream = sName(0);
const keys = createStreamSyncKeyPorts(
  `0x${"11".repeat(32)}${"22".repeat(32)}1b`,
  nodeStreamCrypto,
);

afterEach(closeWorldDrivers);

function rows(count: number, firstId = 0, pad = 32 * 1024, padWith = "x") {
  return Array.from({ length: count }, (_, offset) => ({
    stream,
    id: firstId + offset,
    pad,
    padWith,
  }));
}

describe("connection log publication sizes", () => {
  it("commits a small first segment before uploading the rest", async () => {
    const w = await world({ streams: 1 });
    const secondUploadStarted = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    let uploads = 0;
    const writer = await w.device("writer", {
      streamCrypto: nodeStreamCrypto,
      async beforePut(key) {
        if (!key.startsWith(`${LOG}/s-`) || ++uploads !== 2) return;
        secondUploadStarted.resolve();
        await release.promise;
      },
    });
    await writer.run("import", rows(160));
    const publishing = writer.cycle();
    try {
      await Promise.race([secondUploadStarted.promise, publishing]);
      expect(uploads).toBe(2);
      expect(w.gateway.versions.get(LOG)).toHaveLength(1);
      const [first] = (await w.segmentKeys()).values();
      expect((await w.innerBlobs.get(first!))!.byteLength).toBeLessThanOrEqual(
        2 * MiB,
      );
      const observer = await w.device("observer", {
        progressiveFirstLoad: true,
      });
      await observer.cycle();
      expect(await observer.position()).toBe(1);
      const prefix = await observer.records();
      expect(prefix.length).toBeGreaterThan(0);
      expect(prefix.length).toBeLessThan(160);
    } finally {
      release.resolve();
      await publishing;
    }
  });

  it("fills bulk segments under the sealed cap, including multibyte bodies", async () => {
    const w = await world({ streams: 1 });
    const writer = await w.device("writer", { streamCrypto: nodeStreamCrypto });
    await writer.run("import", rows(380, 0, 16 * 1024, "€"), {
      checkpoints: { [stream]: "c".repeat(512 * 1024) },
    });
    await publishLog(
      {
        ...writer.deps,
        keys: { ...keys, namespaceHmac: writer.deps.keys.namespaceHmac },
        segmentReaderLimitBytes: () => 16 * MiB,
      },
      CONNECTION_ID,
    );
    const sizes = [];
    for (const key of w.innerBlobs.keys()) {
      if (!key.startsWith(`${LOG}/s-`)) continue;
      const cipher = (await w.innerBlobs.get(key))!;
      const clear = await keys.decrypt(LOG, cipher);
      const decoded = decodeSegment(clear);
      if (decoded.kind !== "ok")
        throw new Error("published segment did not decode");
      sizes.push({
        position: decoded.segment.position,
        clear: clear.byteLength,
        sealed: cipher.byteLength,
      });
    }
    sizes.sort((a, b) => a.position - b.position);
    expect(sizes[0]!.sealed).toBeLessThanOrEqual(2 * MiB);
    expect(sizes[1]!.clear).toBeGreaterThan(15 * MiB);
    expect(sizes.every((size) => size.sealed <= 16 * MiB)).toBe(true);
  });

  it("honors a lower limit of a reader of this connection", async () => {
    const limit = 3 * MiB;
    const w = await world({ streams: 1 });
    const writer = await w.device("writer", { streamCrypto: nodeStreamCrypto });
    const observer = await w.device("observer", {
      streamCrypto: nodeStreamCrypto,
      async beforeGet(key) {
        if (
          key.startsWith(`${LOG}/s-`) &&
          (await w.innerBlobs.get(key))!.byteLength > limit
        )
          throw new Error("segment exceeds observer's limit");
      },
    });
    await writer.run("initial", rows(2));
    await writer.cycle();
    await observer.cycle();
    await writer.run("import", rows(144, 2), { full: false });
    await publishLog(
      { ...writer.deps, segmentReaderLimitBytes: () => limit },
      CONNECTION_ID,
    );
    await observer.cycle();
    expect(await observer.rows()).toEqual(await writer.rows());
  });

  it("restores and replays mixed-size history to the same rows", async () => {
    const w = await world({ streams: 1 });
    const writer = await w.device("writer", { streamCrypto: nodeStreamCrypto });
    const warm = await w.device("warm", { streamCrypto: nodeStreamCrypto });
    await writer.run("initial", rows(2));
    await writer.cycle();
    await warm.cycle();

    await writer.run(
      "import",
      [
        { stream, id: 0, remove: true },
        ...rows(270, 2, 64 * 1024),
        { stream, id: 272, pad: 5 * MiB },
      ],
      { full: false },
    );
    await publishLog(
      { ...writer.deps, segmentReaderLimitBytes: () => 16 * MiB },
      CONNECTION_ID,
    );

    const segmentKeys = await w.segmentKeys();
    const sizes = await Promise.all(
      [...segmentKeys.values()].map(
        async (key) => (await w.innerBlobs.get(key))!.byteLength,
      ),
    );
    expect(sizes.length).toBeGreaterThan(1);
    expect(Math.min(...sizes)).toBeLessThan(2 * MiB);
    expect(Math.max(...sizes)).toBeGreaterThan(15 * MiB);

    const head = w.gateway.versions.get(LOG)!;
    const original = [...head];
    head.splice(1);
    await writer.cycle();
    expect(w.gateway.versions.get(LOG)).toEqual(original);

    await warm.cycle();
    const cold = await w.device("cold", { streamCrypto: nodeStreamCrypto });
    await cold.cycle();
    expect(await cold.rows()).toEqual(await warm.rows());
    expect(await cold.rows()).toEqual(await writer.rows());
  });
});
