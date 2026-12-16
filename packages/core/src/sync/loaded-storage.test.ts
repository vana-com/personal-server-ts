import { describe, expect, it } from "vitest";
import type { AccountStorageModeValue } from "../api/account-storage-mode.js";
import type { DataStoragePort } from "../ports/index.js";
import type { IndexEntry } from "../storage/index/types.js";
import { loadedScopesStorage } from "./loaded-storage.js";
import { failedLoad } from "./scope-load.js";

const SCOPE = "chatgpt.conversations";
const AT = "2026-01-21T10:00:00Z";
const entry = (id: number, version: number, collectedAt = AT) =>
  ({ id, version, scope: SCOPE, collectedAt, sizeBytes: 3 }) as IndexEntry;

function setup(loads?: Parameters<typeof loadedScopesStorage>[1]) {
  const state = {
    mode: "unswitched" as AccountStorageModeValue,
    current: entry(1, 1) as IndexEntry | undefined,
    onRead: () => {},
    onPull: () => {},
  };
  const base = {
    kind: "custom",
    findEntry: () => state.current,
    readEnvelope: async () => {
      state.onRead();
      return { data: "secret" };
    },
    readEnvelopeStream: async () =>
      new ReadableStream({
        pull(controller) {
          state.onPull();
          controller.enqueue(new Uint8Array(1));
        },
      }),
  } as unknown as DataStoragePort;
  const view = loadedScopesStorage(
    base,
    loads ?? [{ scope: SCOPE, state: "loaded", file: entry(1, 1) }],
    { read: () => state.mode },
  );
  return { state, view };
}

describe("the storage of one hosted request", () => {
  it("hands out the loaded file, and only that version", async () => {
    const { view } = setup();
    expect(view.countVersions(SCOPE)).toBe(1);
    expect(view.listScopes({}).scopes.map(({ scope }) => scope)).toEqual([
      SCOPE,
    ]);
    await expect(view.readEnvelope(SCOPE, AT)).resolves.toEqual({
      data: "secret",
    });
    await expect(
      view.readEnvelope(SCOPE, "2026-01-01T10:00:00Z"),
    ).rejects.toMatchObject({ errorCode: "DATA_LOAD_UNAVAILABLE" });
  });

  it.each(["switched", "unknown"] as const)(
    "throws away what it read once the account is %s",
    async (mode) => {
      const { state, view } = setup();
      state.onRead = () => (state.mode = mode);
      await expect(view.readEnvelope(SCOPE, AT)).rejects.toMatchObject({
        code: 503,
      });
      expect(() => view.findEntry({ scope: SCOPE })).toThrow();
      expect(() => view.listScopes({})).toThrow();
    },
  );

  it("ends a stream when the account switches part way", async () => {
    const { state, view } = setup();
    const reader = (await view.readEnvelopeStream!(SCOPE, AT)).getReader();
    expect((await reader.read()).done).toBe(false);
    state.mode = "switched";
    await expect(
      (async () => {
        for (let i = 0; i < 5; i++) await reader.read();
      })(),
    ).rejects.toMatchObject({ errorCode: "STREAM_READ_UNAVAILABLE" });
  });

  it("has no file for a time before it was collected", () => {
    const { view } = setup();
    const at = (time: string) => view.findEntry({ scope: SCOPE, at: time });
    expect(at("2025-01-31T00:00:00Z")).toBeUndefined();
    expect(at("not a time")).toBeUndefined();
    expect(at(AT)).toMatchObject({ id: 1 });
    expect(at("2026-01-21T10:00:00.000Z")).toMatchObject({ id: 1 });
    expect(at("2026-06-01T00:00:00Z")).toMatchObject({ id: 1 });
  });

  it("ends a stream whose file was replaced after it was handed out", async () => {
    const { state, view } = setup();
    const stream = await view.readEnvelopeStream!(SCOPE, AT);
    // The file is opened by path on the first read, which comes later.
    state.onPull = () => (state.current = entry(2, 2));
    await expect(new Response(stream).text()).rejects.toMatchObject({
      errorCode: "DATA_LOAD_UNAVAILABLE",
    });
  });

  it("is a retryable failure when the file was replaced during the read", async () => {
    for (const replacement of [entry(2, 2), undefined]) {
      const { state, view } = setup();
      state.onRead = () => {
        state.current = replacement;
        if (!replacement) throw new Error("ENOENT");
      };
      await expect(view.readEnvelope(SCOPE, AT)).rejects.toMatchObject({
        errorCode: "DATA_LOAD_UNAVAILABLE",
      });
    }
  });

  it("tells a scope that failed from one that has no file", () => {
    const { view } = setup([
      failedLoad("chatgpt.*", "storage_unavailable"),
      { scope: "github.profile", state: "absent" },
    ]);
    expect(() => view.findEntry({ scope: SCOPE })).toThrow();
    expect(view.findEntry({ scope: "github.profile" })).toBeUndefined();
  });

  it("writes nothing", () => {
    const { view } = setup();
    expect(() => view.deleteScope(SCOPE)).toThrow(/read-only/);
    expect(() => view.writeEnvelope({} as never)).toThrow(/read-only/);
  });
});
