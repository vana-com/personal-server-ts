import { describe, expect, it } from "vitest";
import type { OwnedAccountStorageMode } from "@opendatalabs/personal-server-ts-core/api";
import type { LocalSync } from "@opendatalabs/personal-server-ts-core/localdb";
import { createStreamSyncHeldSources } from "./stream-sync-held-sources.js";

function setup(mode: "switched" | "unswitched" | "unknown" = "switched") {
  const state = {
    reads: 0,
    fail: false,
    held: { amazon: ["items"] } as Record<string, string[]>,
  };
  const localSync = async () => {
    state.reads++;
    if (state.fail) throw new Error("database unreadable");
    return {
      declarations: {
        connectors: async () => Object.keys(state.held),
        streamsOf: async (connector: string) => state.held[connector] ?? [],
      },
    } as unknown as LocalSync;
  };
  const owned = { owner: "0x1", read: () => mode } as OwnedAccountStorageMode;
  return {
    state,
    held: createStreamSyncHeldSources({ mode: owned, localSync }),
  };
}

describe("stream-sync held sources", () => {
  it("holds nothing until it is refreshed", () => {
    expect(setup().held.connectors()).toEqual([]);
  });

  it("holds the connectors and streams a switched database has", async () => {
    const { held } = setup();
    await held.refresh();
    expect(held.connectors()).toEqual(["amazon"]);
    expect(held.streamsOf("amazon")).toEqual(["items"]);
    expect(held.streamsOf("youtube")).toEqual([]);
  });

  it("holds nothing, and never reads, on an account that is not switched", async () => {
    for (const mode of ["unswitched", "unknown"] as const) {
      const { held, state } = setup(mode);
      await held.refresh();
      expect(held.connectors()).toEqual([]);
      expect(state.reads).toBe(0);
    }
  });

  it("drops what it held when the database becomes unreadable", async () => {
    const { held, state } = setup();
    await held.refresh();
    state.fail = true;
    await held.refresh();
    expect(held.connectors()).toEqual([]);
  });

  it("shares one read between overlapping refreshes", async () => {
    const { held, state } = setup();
    await Promise.all([held.refresh(), held.refresh(), held.refresh()]);
    expect(state.reads).toBe(1);
  });
});
