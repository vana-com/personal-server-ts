import { afterEach, describe, expect, it, vi } from "vitest";
import { probeSync, probeSyncStatus } from "./probes.js";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("sandbox sync probe", () => {
  it("is ready once the requested scope is hydrated during full sync", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(
          JSON.stringify({
            enabled: true,
            running: true,
            syncing: true,
            lastSync: null,
            pendingFiles: 0,
            hydratedScopes: ["chatgpt.conversations"],
            errors: [],
          }),
          { status: 200 },
        ),
      ),
    );

    const result = await probeSyncStatus(
      "http://sandbox",
      "token",
      undefined,
      "chatgpt.conversations",
    );

    expect(result.ready).toBe(true);
  });

  it("uses the full-sync predicate when no requested scope is provided", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(
          JSON.stringify({
            enabled: true,
            running: true,
            syncing: true,
            lastSync: null,
            pendingFiles: 0,
            hydratedScopes: ["chatgpt.conversations"],
            errors: [],
          }),
          { status: 200 },
        ),
      ),
    );

    await expect(probeSyncStatus("http://sandbox", "token")).resolves.toEqual(
      expect.objectContaining({ ready: false }),
    );
  });

  it.each([
    ["another hydrated scope", ["instagram.profile"]],
    ["an older server response", undefined],
  ])(
    "uses the full-sync predicate for a requested scope with %s",
    async (_case, hydratedScopes) => {
      vi.stubGlobal(
        "fetch",
        vi.fn().mockResolvedValue(
          new Response(
            JSON.stringify({
              enabled: true,
              running: true,
              syncing: true,
              lastSync: null,
              pendingFiles: 0,
              ...(hydratedScopes === undefined ? {} : { hydratedScopes }),
              errors: [],
            }),
            { status: 200 },
          ),
        ),
      );

      await expect(
        probeSyncStatus(
          "http://sandbox",
          "token",
          undefined,
          "chatgpt.conversations",
        ),
      ).resolves.toEqual(expect.objectContaining({ ready: false }));
    },
  );

  it.each([["unregistered", "Register this Personal Server before syncing."]])(
    "fails immediately when sync is blocked by %s",
    async (reason, message) => {
      vi.stubGlobal(
        "fetch",
        vi.fn().mockResolvedValue(
          new Response(
            JSON.stringify({
              enabled: true,
              running: true,
              syncing: false,
              blocked: { reason, message },
              lastSync: null,
              lastProcessedTimestamp: null,
              pendingFiles: 0,
              errors: [],
            }),
            { status: 200 },
          ),
        ),
      );

      await expect(probeSync("http://sandbox", "token")).rejects.toThrow(
        `Sandbox sync failed: ${reason}: ${message}`,
      );
    },
  );

  it.each([
    "account_mode_unknown",
    "stream_sync_unavailable",
    "registration_check_failed",
  ])("is ready when %s: the read itself refuses", async (reason) => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        Response.json({
          syncing: false,
          lastSync: null,
          pendingFiles: 0,
          blocked: { reason, message: "refused" },
        }),
      ),
    );
    await expect(probeSync("http://sandbox", "token")).resolves.toBe(true);
  });

  it("is ready once every scope of a joined list is loaded", async () => {
    let hydratedScopes = ["chatgpt.conversations"];
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        Response.json({ syncing: true, lastSync: null, hydratedScopes }),
      ),
    );
    const probe = () =>
      probeSync(
        "http://sandbox",
        "token",
        undefined,
        "chatgpt.conversations,spotify.profile",
      );
    await expect(probe()).resolves.toBe(false);
    hydratedScopes = ["spotify.profile", "chatgpt.conversations"];
    await expect(probe()).resolves.toBe(true);
  });
});
