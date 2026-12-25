// A stored object read within a limit, through the adapters' real bounded
// reader of a response.
import { describe, expect, it, vi } from "vitest";
import { readBoundedResponse } from "../additions/budget.js";
import type {
  BoundedStorageAdapter,
  StorageAdapter,
} from "../storage/adapters/interface.js";
import { createStorageStreamSyncBlobs } from "./blobs.js";
import { BlobOverLimitError } from "./ports.js";

/** An object of ten chunks of 100 bytes, and how many were read. */
function stored(
  options: { declared?: boolean; answers?: (Response | undefined)[] } = {},
) {
  const sent = { chunks: 0, cancelled: false };
  const exists = vi.fn(async () => true);
  const answers = [...(options.answers ?? [])];
  const object = () =>
    new Response(
      new ReadableStream<Uint8Array>(
        {
          pull(to) {
            if (sent.chunks === 10) return to.close();
            sent.chunks++;
            to.enqueue(new Uint8Array(100).fill(sent.chunks));
          },
          cancel: () => void (sent.cancelled = true),
        },
        { highWaterMark: 0 },
      ),
      { headers: options.declared ? { "content-length": "1000" } : {} },
    );
  const adapter = {
    urlForKey: (key: string) => `https://storage.test/${key}`,
    exists,
    downloadBounded: async (_url, budget) => {
      budget.charge();
      const response = answers.shift() ?? object();
      if (!response.ok) {
        // The part that arrived before the connection broke.
        budget.charge(700);
        throw Object.assign(new Error("failed"), { status: response.status });
      }
      return readBoundedResponse(response, budget);
    },
  } as Partial<BoundedStorageAdapter> as BoundedStorageAdapter;
  const blobs = createStorageStreamSyncBlobs(adapter, { baseDelayMs: 0 });
  const took: number[] = [];
  const read = (limit: number | (() => number)) =>
    blobs.getBounded("k", {
      limit: typeof limit === "number" ? () => limit : limit,
      took: (bytes) => void took.push(bytes),
    });
  return { read, took, sent, exists };
}

describe("getBounded", () => {
  it.each([true, false])(
    "reads an object exactly as large as the limit (declared: %s)",
    async (declared) => {
      const { read, took } = stored({ declared });
      expect((await read(1000))?.length).toBe(1000);
      expect(took.at(-1)).toBe(1000);
    },
  );

  it("reads nothing of an object declared above the limit", async () => {
    const { read, sent, exists } = stored({ declared: true });
    await expect(read(999)).rejects.toEqual(new BlobOverLimitError(1000));
    expect(sent).toEqual({ chunks: 0, cancelled: true });
    expect(exists).not.toHaveBeenCalled();
  });

  it("ends the transfer where an object of unknown length passes the limit", async () => {
    const { read, sent, took } = stored();
    await expect(read(250)).rejects.toEqual(new BlobOverLimitError(300));
    expect(sent).toEqual({ chunks: 3, cancelled: true });
    expect(took.at(-1)).toBe(200);
  });

  it("obeys a limit that falls while the object arrives", async () => {
    const { read, sent } = stored({ declared: true });
    await expect(
      read(() => (sent.chunks < 5 ? 1000 : 400)),
    ).rejects.toBeInstanceOf(BlobOverLimitError);
    expect(sent.chunks).toBe(5);
  });

  it("counts a download that is tried again from its start", async () => {
    const { read, took } = stored({
      answers: [new Response(null, { status: 500 })],
    });
    expect((await read(1000))?.length).toBe(1000);
    expect(took.slice(0, 4)).toEqual([0, 700, 0, 100]);
  });

  it("answers null for an object that is not there", async () => {
    const { read } = stored({ answers: [new Response(null, { status: 404 })] });
    expect(await read(1000)).toBeNull();
  });

  it("is absent on an adapter that cannot bound a download", () => {
    const plain = { urlForKey: (key: string) => key } as StorageAdapter;
    expect(createStorageStreamSyncBlobs(plain)).not.toHaveProperty(
      "getBounded",
    );
  });
});
