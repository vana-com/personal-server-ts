import { describe, expect, it, vi } from "vitest";
import {
  handlePersonalServerDataRequest,
  type PersonalServerDataApiDeps,
} from "./index.js";
import { createMemoryDataStorage } from "../test-utils/memory-storage.js";

describe("paid stream read refusal before payment", () => {
  it.each([
    [{ kind: "read_not_registered" }, 503, "READ_NOT_REGISTERED"],
    [{ kind: "unavailable", reason: "deleted" }, 410, "DATA_DELETED"],
  ] as const)(
    "refuses %j before requesting a payment",
    async (decision, status, code) => {
      const resolve = vi.fn(async () => decision);
      const authorizeBuilderRead = vi.fn(async () => ({
        builder: "0x1000000000000000000000000000000000000001" as const,
        grantId: "grant",
      }));
      const paymentFetch = vi.fn();
      const getGrant = vi.fn();
      const deps = {
        storage: createMemoryDataStorage(),
        accountStorageMode: { owner: "fixture", read: () => "switched" },
        streamSyncRead: { resolve },
        auth: { authorizeBuilderRead },
        paymentEnabled: true,
        paymentFetch,
        gateway: { getGrant },
        gatewayConfig: { chainId: 14800 },
        gatewayUrl: "https://gateway.test",
      } as unknown as PersonalServerDataApiDeps;
      const response = await handlePersonalServerDataRequest(
        new Request("https://server.test/pdpp.fixture.items"),
        deps,
      );
      expect(response.status).toBe(status);
      expect(JSON.stringify(await response.json())).toContain(code);
      expect(resolve).toHaveBeenCalledWith(
        expect.objectContaining({ requireRegistered: true }),
      );
      expect(authorizeBuilderRead.mock.invocationCallOrder[0]).toBeLessThan(
        resolve.mock.invocationCallOrder[0]!,
      );
      expect(getGrant).not.toHaveBeenCalled();
      expect(paymentFetch).not.toHaveBeenCalled();
      if (status === 503) expect(response.headers.get("retry-after")).toBe("5");
    },
  );

  it("names the storage choice, not missing data, for a stream kept only on this computer", async () => {
    const resolve = vi.fn();
    const getGrant = vi.fn();
    const response = await handlePersonalServerDataRequest(
      new Request("https://server.test/pdpp.fixture.items"),
      {
        storage: createMemoryDataStorage(),
        accountStorageMode: { owner: "fixture", read: () => "switched" },
        streamSyncRead: { resolve },
        auth: {
          authorizeBuilderRead: async () => ({
            builder: "0x1000000000000000000000000000000000000001",
            grantId: "grant",
          }),
        },
        paymentEnabled: true,
        cloudStorageOff: () => true,
        gateway: { getGrant },
        gatewayConfig: { chainId: 14800 },
        gatewayUrl: "https://gateway.test",
      } as unknown as PersonalServerDataApiDeps,
    );
    expect(response.status).toBe(403);
    expect(await response.json()).toMatchObject({
      error: { errorCode: "CLOUD_STORAGE_OFF" },
    });
    expect(resolve).not.toHaveBeenCalled();
    expect(getGrant).not.toHaveBeenCalled();
  });
});

it("stops a resumed stream before the first chunk pulled after grant revocation", async () => {
  let revoked = false;
  const authorizeBuilderRead = vi.fn(async () => {
    if (revoked) throw new Error("grant revoked");
    return { builder: "app", grantId: "grant" };
  });
  const chunks = [new Uint8Array([1]), new Uint8Array([2])];
  const cancel = vi.fn();
  const response = await handlePersonalServerDataRequest(
    new Request("https://server.test/pdpp.fixture.items?cursor=saved"),
    {
      storage: createMemoryDataStorage(),
      accountStorageMode: { owner: "fixture", read: () => "switched" },
      streamSyncRead: {
        resolve: async () => ({
          kind: "view",
          connector: "fixture",
          ns: "",
          cursor: "saved",
          served: { scope: "pdpp.fixture~.items", version: 1 },
          body: new ReadableStream(
            {
              pull(controller) {
                const chunk = chunks.shift();
                if (chunk) controller.enqueue(chunk);
                else controller.close();
              },
              cancel,
            },
            { highWaterMark: 0 },
          ),
        }),
      },
      auth: { authorizeBuilderRead },
      accessLogWriter: { write: async () => undefined },
    } as unknown as PersonalServerDataApiDeps,
  );
  expect(response.status).toBe(200);
  const reader = response.body!.getReader();
  expect((await reader.read()).value).toEqual(new Uint8Array([1]));
  revoked = true;
  await expect(reader.read()).rejects.toThrow("grant revoked");
  expect(cancel).toHaveBeenCalledOnce();
});
