import { expect, it } from "vitest";
import { deferred } from "../front/clock.test-utils.js";
import { CallbackFailed, type CancellableCallbacks } from "./callbacks.js";
import type { LiveRequest } from "./live-requests.js";
import { createPositionWriter } from "./position-writer.js";

function request(id: string, ...keys: string[]): LiveRequest {
  return {
    id,
    signal: new AbortController().signal,
    positionKeys: new Set(keys),
    loads: new Map(),
    read: new Set(),
    access: {
      sources: new Set(["chat", "music"]),
      files: [],
      mayReadSource: (connector) =>
        connector === "chat" || connector === "music",
      mayReadPath: () => false,
    },
  };
}

function writer(
  savePosition: CancellableCallbacks["savePosition"],
  loadPosition?: CancellableCallbacks["loadPosition"],
) {
  const unexpected = async (): Promise<never> => {
    throw new Error("Unexpected callback");
  };
  const result = createPositionWriter({
    savePosition,
    loadPosition: loadPosition ?? unexpected,
    listPositions: unexpected,
    signStorageRead: unexpected,
    signCutoverRead: unexpected,
  });
  for (const connector of ["chat", "music", "other"]) {
    result.queue(connector, {
      connector,
      namespace: "",
      controlVersion: 1,
      logPosition: 1,
    });
  }
  return result;
}

it("never writes outside the grant, even when the reader reports another source", async () => {
  const saved: string[] = [];
  const { savePositions } = writer(async ({ position }) => {
    saved.push(position.connector);
  });
  await savePositions(request("one", "chat", "other"));
  expect(saved.sort()).toEqual(["chat", "music"]);
});

it("releases an answer while a granted background retry is still pending", async () => {
  const held = deferred<void>();
  const { savePositions, unsaved } = writer(async ({ position }) => {
    if (position.connector === "chat") await held.promise;
  });
  try {
    await expect(
      savePositions(request("one", "music")),
    ).resolves.toBeUndefined();
    expect(unsaved.has("chat")).toBe(true);
    expect(unsaved.has("music")).toBe(false);
  } finally {
    held.resolve();
  }
});

it("lets a newer checkpoint advance during an older save for the same source", async () => {
  const held = deferred<void>();
  const versions: number[] = [];
  const { savePositions, queue, unsaved } = writer(async ({ position }) => {
    if (position.connector !== "chat") return;
    versions.push(position.logPosition);
    if (position.logPosition === 1) await held.promise;
  });
  const first = savePositions(request("one", "chat"));
  queue("chat", { ...unsaved.get("chat")!.position, logPosition: 2 });
  const second = savePositions(request("two", "chat"));
  expect(versions).toEqual([1, 2]);
  held.resolve();
  await Promise.all([first, second]);
  expect(versions).toEqual([1, 2]);
  expect(unsaved.has("chat")).toBe(false);
});

it("ignores a stale save failure without retiring the reloaded checkpoint", async () => {
  const held = deferred<void>();
  const attempts: string[] = [];
  const { queue, unsaved, savePositions, setGeneration } = writer(
    async ({ requestId, position }) => {
      if (position.connector !== "chat") return;
      attempts.push(requestId);
      if (requestId === "old") {
        await held.promise;
        throw new CallbackFailed(409);
      }
    },
  );
  const checkpoint = unsaved.get("chat")!.position;
  const old = savePositions(request("old", "chat"));
  setGeneration("chat", 1);
  queue("chat", checkpoint);
  held.resolve();
  expect(await old).toBeUndefined();
  await savePositions(request("new", "chat"));
  expect(attempts).toEqual(["old", "new"]);
});

it("gives a fast retry a turn across ten short requests despite a slow source", async () => {
  const attempts: string[] = [];
  const { savePositions } = writer(async ({ position }, signal) => {
    attempts.push(position.connector);
    if (position.connector === "chat")
      await new Promise<void>((_, reject) =>
        signal.addEventListener("abort", () => reject(signal.reason), {
          once: true,
        }),
      );
    throw new CallbackFailed(503);
  });
  for (let i = 0; i < 10; i++) {
    const end = new AbortController();
    await savePositions({ ...request(String(i)), signal: end.signal });
    end.abort();
    await new Promise((resolve) => setImmediate(resolve));
  }
  expect(attempts).toContain("music");
});

it("keeps room for an answer when background retries stall", async () => {
  const held = deferred<void>();
  const { savePositions, queue, unsaved } = writer(async ({ position }) => {
    if (position.connector === "chat") await held.promise;
  });
  const chat = unsaved.get("chat")!.position;
  unsaved.clear();
  for (let i = 0; i < 8; i++) {
    const namespace = i.toString().padStart(16, "0");
    queue(namespace, { ...chat, namespace });
    await savePositions(request(String(i)));
  }
  queue("music", { ...chat, connector: "music" });
  try {
    await expect(
      savePositions(request("answer", "music")),
    ).resolves.toBeUndefined();
    expect(unsaved.has("music")).toBe(false);
  } finally {
    held.resolve();
  }
});

it("shares eight slots across foreground loads and stalled retries", async () => {
  const held = deferred<void>();
  let retries = 0,
    active = 0,
    peak = 0;
  const { savePositions, loadPosition, queue, unsaved } = writer(
    async () => {
      retries++;
      peak = Math.max(peak, ++active);
      await held.promise;
      active--;
    },
    async () => {
      peak = Math.max(peak, ++active);
      await new Promise((resolve) => setImmediate(resolve));
      active--;
      return null;
    },
  );
  const chat = unsaved.get("chat")!.position;
  unsaved.clear();
  try {
    for (let i = 0; i < 8; i++) {
      const namespace = i.toString().padStart(16, "0");
      queue(namespace, { ...chat, namespace });
      await savePositions(request(String(i)));
    }
    const foreground = request("foreground");
    await Promise.all(
      Array.from({ length: 8 }, (_, i) =>
        loadPosition(
          {
            requestId: foreground.id,
            source: {
              connector: "music",
              namespace: String(i).padStart(16, "0"),
            },
          },
          foreground.signal,
        ),
      ),
    );
    expect(peak).toBe(8);
    expect(retries).toBeGreaterThan(0);
    expect(retries).toBeLessThanOrEqual(2);
  } finally {
    held.resolve();
  }
});
