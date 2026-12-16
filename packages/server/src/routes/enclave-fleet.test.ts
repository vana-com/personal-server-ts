import { describe, expect, it, vi } from "vitest";
import { enclaveFleetRoutes } from "./enclave-fleet.js";

describe("enclave fleet scoped readiness", () => {
  it("requires the local sandbox token before hydrating or observing owner data", async () => {
    const hydrate = vi.fn();
    const observe = vi.fn();
    const app = enclaveFleetRoutes({
      accessToken: "local-secret",
      hydrate,
      observe,
    });
    const response = await app.request("/readiness", {
      method: "POST",
      body: JSON.stringify({ scopes: [{ scope: "spotify.profile" }] }),
    });
    expect(response.status).toBe(401);
    expect(hydrate).not.toHaveBeenCalled();
    expect(observe).not.toHaveBeenCalled();
  });
});

it("reports requested scope/version readiness only after its scoped hydration settles", async () => {
  let hydrated = false;
  const app = enclaveFleetRoutes({
    accessToken: "local-secret",
    hydrate: async () => {
      hydrated = true;
      return [];
    },
    observe: async () => ({ dataVersion: hydrated ? 2 : 1, ready: hydrated }),
  });
  const response = await app.request("/readiness", {
    method: "POST",
    headers: { authorization: "Bearer local-secret" },
    body: JSON.stringify({
      hydrate: true,
      scopes: [{ scope: "spotify.profile", minimumVersion: 3 }],
    }),
  });
  expect(response.status).toBe(200);
  expect(await response.json()).toEqual([
    {
      scope: "spotify.profile",
      dataVersion: 2,
      state: "pending",
      observedAt: expect.any(String),
    },
  ]);
});

const ask = async (
  scopes: string[],
  found: Array<{ scope: string; state: string }> = [],
) => {
  const app = enclaveFleetRoutes({
    accessToken: "local-secret",
    hydrate: async () => found as never,
    observe: async (_scope, loads) => ({
      dataVersion: loads.length > 0 ? 4 : null,
      ready: loads.length > 0,
    }),
  });
  return app.request("/readiness", {
    method: "POST",
    headers: { authorization: "Bearer local-secret" },
    body: JSON.stringify({
      hydrate: true,
      scopes: scopes.map((scope) => ({ scope })),
    }),
  });
};

it("answers for the pattern of a grant", async () => {
  const loaded = { scope: "chatgpt.conversations", state: "loaded" };
  const failed = {
    scope: "chatgpt.memories",
    state: "failed",
    reason: "storage_unavailable",
    retryable: true,
  };
  const state = async (found: Array<{ scope: string; state: string }>) =>
    ((await (await ask(["chatgpt.*"], found)).json()) as unknown[])[0];
  expect(await state([loaded])).toMatchObject({
    scope: "chatgpt.*",
    state: "ready",
    dataVersion: 4,
  });
  expect(await state([loaded, failed])).toMatchObject({ state: "error" });
  expect(await state([])).toMatchObject({ state: "pending" });
  expect((await ask(["*"])).status).toBe(200);
});

it("takes as many scopes as the controller passes on, and no names that read nothing", async () => {
  const many = (count: number) =>
    Array.from({ length: count }, (_, i) => `source${i}.items`);
  expect((await ask(many(64))).status).toBe(200);
  expect((await ask(many(65))).status).toBe(400);
  for (const scope of ["write:memory.claude", "chat*", "a.*.b", ".*"])
    expect((await ask([scope])).status, scope).toBe(400);
});

it("tells a scope that failed to load apart from one that is still pending", async () => {
  const app = enclaveFleetRoutes({
    accessToken: "local-secret",
    hydrate: async () => [
      {
        scope: "spotify.profile",
        state: "failed",
        reason: "storage_unavailable",
        retryable: true,
      },
      { scope: "github.profile", state: "absent" },
    ],
    observe: async () => ({ dataVersion: null, ready: false }),
  });
  const response = await app.request("/readiness", {
    method: "POST",
    headers: { authorization: "Bearer local-secret" },
    body: JSON.stringify({
      hydrate: true,
      scopes: [{ scope: "spotify.profile" }, { scope: "github.profile" }],
    }),
  });
  expect(await response.json()).toMatchObject([
    { scope: "spotify.profile", state: "error" },
    { scope: "github.profile", state: "pending" },
  ]);
});
