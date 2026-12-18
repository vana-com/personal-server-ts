import { expect, it } from "vitest";
import { deferred } from "../front/clock.test-utils.js";
import { createPositions, PositionConflict } from "../front/positions.js";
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
    result.unsaved.set(connector, {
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
  const { savePositions, unsaved } = writer(async ({ position }) => {
    if (position.connector !== "chat") return;
    versions.push(position.logPosition);
    if (position.logPosition === 1) await held.promise;
  });
  const first = savePositions(request("one", "chat"));
  unsaved.set("chat", { ...unsaved.get("chat")!, logPosition: 2 });
  const second = savePositions(request("two", "chat"));
  expect(versions).toEqual([1, 2]);
  held.resolve();
  await Promise.all([first, second]);
  expect(versions).toEqual([1, 2]);
  expect(unsaved.has("chat")).toBe(false);
});

it.each(["held", "lost", "not committed"])(
  "advances a coalesced checkpoint when the first reply is %s",
  async (outcome) => {
    const store = createPositions();
    const held = deferred<void>();
    const start = {
      connector: "chat",
      namespace: "",
      controlVersion: 1,
      logPosition: 1,
      logHash: "0x" + "a".repeat(64),
    };
    const first = { ...start, logPosition: 2, logHash: "0x" + "b".repeat(64) };
    const next = { ...start, logPosition: 3, logHash: "0x" + "c".repeat(64) };
    store.save("person", start);
    const { queue, unsaved, savePositions } = writer(
      async ({ position: { previousLogHash, ...position } }) => {
        if (position.logPosition === 2 && outcome === "not committed")
          throw new CallbackFailed(0);
        try {
          store.save("person", position, { previousLogHash });
        } catch (error) {
          if (error instanceof PositionConflict) throw new CallbackFailed(412);
          throw error;
        }
        if (position.logPosition === 2) {
          if (outcome === "lost") throw new CallbackFailed(0);
          await held.promise;
        }
      },
      async ({ source }) => store.load("person", source),
    );
    unsaved.clear();
    queue("chat", first, start.logHash);
    const saving = savePositions(request("one", "chat"));
    if (outcome !== "held") expect(await saving).toBe("unavailable");
    queue("chat", next, first.logHash);
    try {
      expect(await savePositions(request("two", "chat"))).toBeUndefined();
      expect(store.load("person", start)).toEqual(next);
    } finally {
      held.resolve();
      await saving;
    }
  },
);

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
  const { savePositions, unsaved } = writer(async ({ position }) => {
    if (position.connector === "chat") await held.promise;
  });
  const chat = unsaved.get("chat")!;
  unsaved.clear();
  for (let i = 0; i < 8; i++) {
    const namespace = i.toString().padStart(16, "0");
    unsaved.set(namespace, { ...chat, namespace });
    await savePositions(request(String(i)));
  }
  unsaved.set("music", { ...chat, connector: "music" });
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
  const { savePositions, loadPosition, unsaved } = writer(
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
  const chat = unsaved.get("chat")!;
  unsaved.clear();
  try {
    for (let i = 0; i < 8; i++) {
      const namespace = i.toString().padStart(16, "0");
      unsaved.set(namespace, { ...chat, namespace });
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
