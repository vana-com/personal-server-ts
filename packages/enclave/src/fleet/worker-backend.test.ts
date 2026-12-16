import { describe, expect, it, vi } from "vitest";
import { drkId } from "@opendatalabs/vana-sdk/node";
import { createFakeDstackClient } from "../dstack/fake.js";
import { deriveEnclaveIdentity } from "../identity/wallet.js";
import { userPsId } from "../identity/paths.js";
import { seal } from "../sealing/envelope.js";
import { createSandboxRegistry } from "../sandbox/registry.js";
import { createFleetWorkerBackend } from "./worker-backend.js";
import type { FleetAssignment, FleetExecuteRequest } from "./contracts.js";
import type { PrewarmDeps } from "../jobs/run.js";

const owner = "0x1111111111111111111111111111111111111111" as const;
async function setup(drkSecret?: Uint8Array) {
  const client = createFakeDstackClient({ appId: "22".repeat(20) });
  const id = userPsId(14800, owner);
  const derived = await deriveEnclaveIdentity(client, id, 1);
  const sealed = drkSecret
    ? await seal(client, id, 1, drkSecret, 2)
    : await seal(client, id, 1, new Uint8Array(65).fill(7));
  const assignment: FleetAssignment = {
    chainId: 14800,
    userPsId: id,
    identityEpoch: 1,
    nodeId: "a",
    nodeIncarnation: "boot",
    generation: 1,
    controllerTerm: 1,
    state: "ready",
    leaseExpiresAt: new Date(Date.now() + 30_000).toISOString(),
  };
  const runtime = {
    reconcile: vi.fn(),
    start: vi
      .fn()
      .mockResolvedValue({ id: "sandbox-a", origin: "http://sandbox-a" }),
    stop: vi.fn(),
    inspect: vi.fn(),
  };
  const registry = createSandboxRegistry({ runtime });
  const envelope = vi.fn().mockResolvedValue({
    assignment,
    identity: {
      userPsId: id,
      epoch: 1,
      enclaveAddress: derived.address,
      enclavePublicKey: derived.publicKey,
      sealedEnvelope: sealed,
      ...(drkSecret ? { sealedEnvelopeVersion: 2 } : {}),
    },
  });
  const requestFetch = vi.fn(async (input: string, init: RequestInit) => {
    if (input.endsWith("/readiness"))
      return Response.json(
        JSON.parse(String(init.body)).scopes.map((s: { scope: string }) => ({
          scope: s.scope,
          dataVersion: 2,
          state: "ready",
          observedAt: new Date().toISOString(),
        })),
      );
    return Response.json({ jsonrpc: "2.0", id: 1, result: { content: [] } });
  });
  const verifyGrants = vi.fn().mockResolvedValue(undefined);
  const backend = createFleetWorkerBackend({
    envelope,
    verifyGrants,
    fetch: requestFetch as never,
    sandbox: {
      client,
      registry,
      chainId: 14800,
      contracts: {},
      logger: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
    } as unknown as PrewarmDeps,
  });
  const request: FleetExecuteRequest = {
    assignment,
    binding: { owner, chainId: 14800 },
    scopes: [{ scope: "spotify.profile" }],
    requestId: "read",
    deadline: new Date(Date.now() + 30_000).toISOString(),
    message: { jsonrpc: "2.0", id: 1, method: "tools/list" },
    connection: {
      status: "approved",
      grants: [{ grantId: "grant", scopes: ["spotify.profile"] }],
    } as never,
  };
  return {
    backend,
    request,
    envelope,
    runtime,
    registry,
    requestFetch,
    verifyGrants,
  };
}
describe("worker peer execution", () => {
  it("starts the sandbox with the DRK env for a v2 sealed envelope", async () => {
    const drk = new Uint8Array(32).fill(5);
    const f = await setup(
      new TextEncoder().encode(
        JSON.stringify({
          drk: `0x${"05".repeat(32)}`,
          drkId: drkId(drk),
          ownerAddress: owner,
          streamRoot: "drk",
        }),
      ),
    );

    await f.backend.prepare(f.request, new AbortController().signal);

    const env = f.runtime.start.mock.calls[0]?.[0].env as Record<
      string,
      string
    >;
    expect(env).toMatchObject({
      VANA_DRK: `0x${"05".repeat(32)}`,
      OWNER_ADDRESS: owner,
      VANA_STREAM_ROOT: "drk",
      VANA_DRK_ACTIVE: "1",
    });
    expect(env).not.toHaveProperty("VANA_DRK_CAPSULE");
    expect(env).not.toHaveProperty("VANA_MASTER_KEY_SIGNATURE");
  });

  it("starts a sandbox that loads nothing before the request it is for", async () => {
    const f = await setup();
    await f.backend.execute(f.request, new AbortController().signal);
    expect(f.runtime.start.mock.calls[0]?.[0].env.PS_HYDRATE_SCOPES).toBe("");
  });

  it("cold-wakes from the authenticated envelope endpoint and reuses the same local generation", async () => {
    const f = await setup();
    const signal = new AbortController().signal;
    await f.backend.prepare(f.request, signal);
    const result = await f.backend.execute(f.request, signal);
    expect(result.status).toBe(200);
    // One envelope for the warm lease, not one per acquire.
    expect(f.envelope).toHaveBeenCalledTimes(1);
    expect(f.runtime.start).toHaveBeenCalledOnce();
    await f.backend.release(f.request.assignment);
    expect(f.runtime.stop).toHaveBeenCalledWith("sandbox-a");

    // Releasing the lease drops the identity with it.
    await f.backend.prepare(f.request, signal);
    expect(f.envelope).toHaveBeenCalledTimes(2);
  });
  it("rejects a substituted owner or revoked grant before any envelope access or startup", async () => {
    const f = await setup();
    const signal = new AbortController().signal;
    await expect(
      f.backend.execute(
        {
          ...f.request,
          binding: {
            owner: "0x2222222222222222222222222222222222222222",
            chainId: 14800,
          },
        },
        signal,
      ),
    ).rejects.toThrow("owner mismatch");
    f.verifyGrants.mockRejectedValue(new Error("revoked grant"));
    await expect(f.backend.execute(f.request, signal)).rejects.toThrow(
      "revoked grant",
    );
    expect(f.envelope).not.toHaveBeenCalled();
    expect(f.runtime.start).not.toHaveBeenCalled();
  });

  it("runs a read of a scope that a wildcard grant covers, and of no other", async () => {
    const f = await setup();
    const request = (scope: string) => ({
      ...f.request,
      scopes: [{ scope }],
      connection: {
        status: "approved",
        grants: [{ grantId: "grant", scopes: ["spotify.*"] }],
      } as never,
    });
    const signal = new AbortController().signal;
    await expect(
      f.backend.execute(request("spotify.profile"), signal),
    ).resolves.toMatchObject({ status: 200 });
    await expect(
      f.backend.execute(request("gmail.messages"), signal),
    ).rejects.toThrow("scope mismatch");
  });

  it("lets the read answer for a scope that did not load, but not for a pinned version", async () => {
    const f = await setup();
    const signal = new AbortController().signal;
    let state = "error";
    f.requestFetch.mockImplementation(async (input, init) =>
      input.endsWith("/readiness")
        ? Response.json(
            JSON.parse(String(init.body)).scopes.map(
              (s: { scope: string }) => ({
                scope: s.scope,
                dataVersion: null,
                state,
                observedAt: new Date().toISOString(),
              }),
            ),
          )
        : Response.json({ jsonrpc: "2.0", id: 1, result: { content: [] } }),
    );
    const pinned = {
      ...f.request,
      scopes: [{ scope: "spotify.profile", minimumVersion: 2 }],
    };
    expect((await f.backend.execute(f.request, signal)).status).toBe(200);
    await expect(f.backend.execute(pinned, signal)).rejects.toThrow("pinned");
    expect(
      f.requestFetch.mock.calls.filter(([url]) => url.endsWith("/v1/mcp")),
    ).toHaveLength(1);
    state = "pending";
    expect((await f.backend.execute(f.request, signal)).status).toBe(200);
    await expect(f.backend.execute(pinned, signal)).rejects.toThrow("pinned");
  });
});
