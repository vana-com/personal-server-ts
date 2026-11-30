import { describe, expect, it, vi } from "vitest";
import type { LegacyScopeViewPort } from "../storage/legacy-scope-view.js";
import type { LegacyWriteSeal } from "../storage/legacy-write-seal.js";
import { fixedLegacyWriteSeal } from "../test-utils/legacy-write-seal.js";
import type { DeleteScopeResult } from "../sync/workers/delete.js";
import { LegacyWriteRefusedError } from "./legacy-write-gate.js";
import {
  deleteCanonicalSource,
  type CanonicalSourceDeleteDeps,
} from "./canonical-source-delete.js";

const SCOPES = ["oura.activity", "oura.readiness", "oura.sleep"];
const logger = { debug() {}, info() {}, warn() {}, error() {} };

const result = (scope: string, gateway: "ok" | "failed" = "ok") =>
  ({
    scope,
    dataPointId: "0xdp",
    durable: gateway === "ok",
    steps: {
      gateway: { status: gateway },
      storage: { status: "ok" },
      local: { status: "ok", deletedCount: 1 },
    },
    pendingBlobDeletion: false,
  }) as DeleteScopeResult;

function setup(
  options: {
    seal?: LegacyWriteSeal;
    owned?: () => boolean;
    serving?: string[];
    tookOver?: (connector: string) => boolean;
    failStep?: Map<string, "storage" | "local">;
    fail?: Set<string>;
    localOnly?: boolean;
    reset?: (instance: string) => void;
  } = {},
) {
  const seal = options.seal ?? fixedLegacyWriteSeal("unswitched");
  const deleted: string[] = [];
  const order: string[] = [];
  const resetConnection = vi.fn((instance: string) => {
    order.push(`reset:${instance}`);
    options.reset?.(instance);
  });
  const view = {
    ownsScope: vi.fn(options.owned ?? (() => true)),
    connectionsOf: vi.fn(() => options.serving ?? ["oura:a"]),
    connectorTookOver: vi.fn(options.tookOver ?? (() => true)),
  } as unknown as LegacyScopeViewPort;
  const deps: CanonicalSourceDeleteDeps = {
    storage: {} as CanonicalSourceDeleteDeps["storage"],
    seal,
    logger,
    legacyScopeView: view,
    resetConnection,
    syncManager: {
      deleteScope: async (scope, within) =>
        within!(async () => {
          const failed = options.fail?.has(scope) ?? false;
          if (!failed) {
            deleted.push(scope);
            order.push(`delete:${scope}`);
          }
          const step = options.failStep?.get(scope);
          if (step) {
            options.failStep!.delete(scope);
            const r = result(scope);
            r.steps[step] = { status: "failed", error: "boom" } as never;
            return r;
          }
          const r = result(scope, failed ? "failed" : "ok");
          if (options.localOnly) {
            r.durable = false;
            r.steps.gateway = { status: "skipped", reason: "sync-disabled" };
          }
          return r;
        }),
    },
  };
  return { deps, deleted, order, resetConnection };
}

describe("deleteCanonicalSource", () => {
  it("deletes every scope of the connector, then resets each serving connection once", async () => {
    const { deps, order, resetConnection } = setup({
      serving: ["oura:a", "oura:b"],
    });

    const results = await deleteCanonicalSource(deps, "oura-browser");

    expect(results?.map((r) => r.scope)).toEqual(SCOPES);
    expect(order).toEqual([
      ...SCOPES.map((scope) => `delete:${scope}`),
      "reset:oura:a",
      "reset:oura:b",
    ]);
    expect(resetConnection).toHaveBeenCalledTimes(2);
  });

  it("changes nothing and answers null when no connector took the source over", async () => {
    const { deps, deleted, resetConnection } = setup({ owned: () => false });

    expect(await deleteCanonicalSource(deps, "oura-browser")).toBeNull();
    expect(deleted).toEqual([]);
    expect(resetConnection).not.toHaveBeenCalled();
  });

  it("answers null for a connector with no bound scope", async () => {
    const { deps, deleted } = setup();

    expect(await deleteCanonicalSource(deps, "unbound")).toBeNull();
    expect(deleted).toEqual([]);
  });

  it("decides ownership inside the first hold, not when the request arrived", async () => {
    const open = fixedLegacyWriteSeal("unswitched");
    let owned = false;
    let reached!: () => void;
    const atHold = new Promise<void>((resolve) => (reached = resolve));
    let release!: () => void;
    const resume = new Promise<void>((resolve) => (release = resolve));
    const seal: LegacyWriteSeal = {
      ...open,
      commit: async (write) => {
        reached();
        await resume;
        return open.commit(write);
      },
    };
    const { deps, deleted, resetConnection } = setup({
      seal,
      owned: () => owned,
    });

    const running = deleteCanonicalSource(deps, "oura-browser");
    await atHold;
    owned = true; // a connector took the source over while the delete waited
    release();

    expect((await running)?.length).toBe(SCOPES.length);
    expect(deleted).toEqual(SCOPES);
    expect(resetConnection).toHaveBeenCalledTimes(1);
  });

  it("resets nothing when the first tombstone fails, and a retry finishes", async () => {
    const fail = new Set(["oura.activity"]);
    const { deps, deleted, resetConnection } = setup({ fail });

    await expect(
      deleteCanonicalSource(deps, "oura-browser"),
    ).rejects.toMatchObject({
      code: 502,
      message: expect.stringContaining("nothing was deleted"),
    });
    expect(deleted).toEqual([]);
    expect(resetConnection).not.toHaveBeenCalled();

    fail.clear();
    expect((await deleteCanonicalSource(deps, "oura-browser"))?.length).toBe(3);
    expect(resetConnection).toHaveBeenCalledTimes(1);
  });

  it("names the scopes already deleted when a later tombstone fails, and resets nothing", async () => {
    const { deps, resetConnection } = setup({ fail: new Set(["oura.sleep"]) });

    const error = await deleteCanonicalSource(deps, "oura-browser").catch(
      (e) => e,
    );

    expect(error.code).toBe(502);
    expect(error.details.deleted).toEqual(["oura.activity", "oura.readiness"]);
    expect(error.message).toContain(
      "oura.activity, oura.readiness already deleted",
    );
    expect(resetConnection).not.toHaveBeenCalled();
  });

  it("tries every serving connection when a reset fails, then rethrows", async () => {
    const { deps, resetConnection } = setup({
      serving: ["oura:a", "oura:b"],
      reset: (instance) => {
        if (instance === "oura:a") throw new Error("SQLITE_BUSY");
      },
    });

    await expect(deleteCanonicalSource(deps, "oura-browser")).rejects.toThrow(
      "SQLITE_BUSY",
    );
    expect(resetConnection.mock.calls.map(([id]) => id)).toEqual([
      "oura:a",
      "oura:b",
    ]);
  });

  it("resets inside a hold, and nothing once the account switched", async () => {
    const open = fixedLegacyWriteSeal("unswitched");
    let held = false;
    const seal: LegacyWriteSeal = {
      ...open,
      commit: (write) =>
        open.commit(async (hold) => {
          held = true;
          try {
            return await write(hold);
          } finally {
            held = false;
          }
        }),
    };
    const insideHold: boolean[] = [];
    const { deps } = setup({ seal, reset: () => insideHold.push(held) });
    await deleteCanonicalSource(deps, "oura-browser");
    expect(insideHold).toEqual([true]);

    const switched = setup({ seal: fixedLegacyWriteSeal("switched") });
    await expect(
      deleteCanonicalSource(switched.deps, "oura-browser"),
    ).rejects.toBeInstanceOf(LegacyWriteRefusedError);
    expect(switched.deleted).toEqual([]);
    expect(switched.resetConnection).not.toHaveBeenCalled();
  });

  it("writes one audit entry per deleted scope", async () => {
    const { deps } = setup();
    const audit = vi.fn(async () => {});

    await deleteCanonicalSource({ ...deps, audit }, "oura-browser");

    expect(audit.mock.calls.map(([scope]) => scope)).toEqual(SCOPES);
  });

  it("resets the connector that took the source over when the legacy id names it", async () => {
    const { deps, deleted, resetConnection } = setup({
      tookOver: (connector) => connector === "oura-browser",
    });

    const named = await deleteCanonicalSource(deps, "oura");
    expect(named?.length).toBe(SCOPES.length);
    expect(deleted).toEqual(SCOPES);
    expect(resetConnection).toHaveBeenCalledWith("oura:a");
  });

  it("deletes nothing when no connector overlapping the source took it over, or the id binds nothing", async () => {
    const { deps, deleted, resetConnection } = setup({ tookOver: () => false });

    expect(await deleteCanonicalSource(deps, "oura")).toBeNull();
    expect(
      await deleteCanonicalSource(deps, "not-a-bound-connector"),
    ).toBeNull();
    expect(deleted).toEqual([]);
    expect(resetConnection).not.toHaveBeenCalled();
  });

  it("resets nothing and answers 502 when a scope's delete is not durable (local copy only)", async () => {
    const { deps, resetConnection } = setup({ localOnly: true });

    const error = await deleteCanonicalSource(deps, "oura-browser").catch(
      (e) => e,
    );

    expect(error.code).toBe(502);
    expect(error.message).toContain("did not land");
    expect(resetConnection).not.toHaveBeenCalled();
  });

  it.each(["local", "storage"] as const)(
    "answers 502 and resets nothing when the %s step fails, and a retry finishes",
    async (step) => {
      const failStep = new Map([["oura.readiness", step]]);
      const { deps, resetConnection } = setup({ failStep });

      const error = await deleteCanonicalSource(deps, "oura-browser").catch(
        (e) => e,
      );

      expect(error.code).toBe(502);
      expect(error.details.deleted).toEqual(["oura.activity"]);
      expect(error.message).toContain(step);
      expect(resetConnection).not.toHaveBeenCalled();

      const retried = await deleteCanonicalSource(deps, "oura-browser");
      expect(retried?.length).toBe(SCOPES.length);
      expect(resetConnection).toHaveBeenCalledTimes(1);
    },
  );
});
