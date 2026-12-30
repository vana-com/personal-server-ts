// A segment's limits are in UTF-8 bytes. Japanese text is three bytes and an
// emoji four, so a writer that counted string length overfilled its segments.
import {
  DEFAULT_PART_TARGET_BYTES,
  PART_LIMIT_BYTES,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { afterEach, describe, expect, it } from "vitest";
import {
  closeWorldDrivers,
  LOG,
  sName,
  world,
} from "./log-world.test-utils.js";

const MiB = 1024 * 1024;

afterEach(closeWorldDrivers);

/** 64 Ki string units each: 192 KiB of Japanese, 128 KiB of emoji. */
function records(text: string, count: number, firstId = 0) {
  return Array.from({ length: count }, (_, offset) => ({
    stream: sName(0),
    id: firstId + offset,
    pad: (64 * 1024) / text.length,
    padWith: text,
  }));
}

async function segmentSizes(w: Awaited<ReturnType<typeof world>>) {
  const sizes = [];
  for (const key of w.innerBlobs.keys())
    if (key.startsWith(`${LOG}/s-`))
      sizes.push((await w.innerBlobs.get(key))!.byteLength);
  return sizes;
}

describe("publishing many records of multibyte text", () => {
  it.each([
    ["Japanese", "あ", 100],
    ["emoji", "😀", 160],
  ])(
    "publishes %s that would not fit one segment of 16 MiB",
    async (_name, text, count) => {
      // A target that holds these records as string units, not as bytes.
      const w = await world({ streams: 1, partTargetBytes: 12 * MiB });
      const writer = await w.device("writer");
      await writer.run("initial", records("a", 2));
      await writer.cycle();

      await writer.run("import", records(text, count, 2), { full: false });
      await writer.cycle();

      expect(Math.max(...(await segmentSizes(w)))).toBeLessThanOrEqual(
        PART_LIMIT_BYTES,
      );
      const cold = await w.device("cold");
      await cold.cycle();
      expect(await cold.rows()).toEqual(await writer.rows());
    },
  );

  it("keeps segments within the default target", async () => {
    const w = await world({ streams: 1 });
    const writer = await w.device("writer");
    await writer.run("import", records("あ", 60));
    await writer.cycle();

    const sizes = await segmentSizes(w);
    expect(sizes.length).toBeGreaterThan(1);
    // Sealing adds a little to the clear bytes the target counts.
    expect(Math.max(...sizes)).toBeLessThanOrEqual(
      DEFAULT_PART_TARGET_BYTES + 64 * 1024,
    );
  });

  it("finishes a publication that stopped half way", async () => {
    const w = await world({ streams: 1, partTargetBytes: MiB });
    let uploads = 0;
    let fail = true;
    const writer = await w.device("writer", {
      async beforePut(key) {
        if (fail && key.startsWith(`${LOG}/s-`) && ++uploads > 1)
          throw new Error("synthetic upload failure");
      },
    });
    await writer.run("import", records("あ", 20));
    await writer.cycle().catch(() => {});
    expect(await segmentSizes(w)).toHaveLength(1);

    fail = false;
    await writer.cycle();
    const cold = await w.device("cold");
    await cold.cycle();
    expect(await cold.rows()).toEqual(await writer.rows());
    expect(Object.keys(await cold.rows())).not.toHaveLength(0);
  });
});
