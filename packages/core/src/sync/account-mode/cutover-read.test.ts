import { describe, expect, it, vi } from "vitest";
import { privateKeyToAccount } from "viem/accounts";
import type { Hex } from "viem";
import { createCutoverReader, cutoverStatusUri } from "./cutover-read.js";
import { STREAM_CUTOVER_TYPES } from "./cutover-signature.js";

const owner = privateKeyToAccount(`0x${"11".repeat(32)}`);
const server = privateKeyToAccount(`0x${"12".repeat(32)}`);
const stranger = privateKeyToAccount(`0x${"13".repeat(32)}`);
const chainId = 14800;
const registryAddress = "0x1111111111111111111111111111111111111111" as const;
const otherRegistry = "0x2222222222222222222222222222222222222222" as const;
// Pinned from the Gateway's policy texts (tests/owner-stream-cutover-policy).
const HASHES: Record<number, Hex> = {
  1: "0xce5da25637f4d8ea3fae7f09f76356f23f06798c2f4e001a74c82adb4fa6bc77",
  2: "0xd071ee42add4508916fa7554e617f79a1137802887cbba68366aa70a47fb78de",
  3: "0xe088d6a6898940ca5d343dc13c85ae26d5a4869ae15e0ad3ea59579b965a7cf9",
};

const identity = {
  chainId: String(chainId),
  registryAddress,
  ownerAddress: owner.address.toLowerCase(),
};

async function receiptOf(
  signer = owner,
  version = 3,
  domain: { chainId?: number; registry?: Hex } = {},
) {
  const signature = await signer.signTypedData({
    domain: {
      name: "Vana Data Portability",
      version: "1",
      chainId: domain.chainId ?? chainId,
      verifyingContract: domain.registry ?? registryAddress,
    },
    types: STREAM_CUTOVER_TYPES,
    primaryType: "ActivateOwnerStreamSync",
    message: {
      ownerAddress: owner.address,
      policyVersion: BigInt(version),
      policyHash: HASHES[version]!,
      deadline: 1600n,
    },
  });
  return {
    ...identity,
    policyVersion: version,
    policyHash: HASHES[version],
    requestHash: `0x${"00".repeat(32)}`,
    deadline: "1600",
    signature,
    signerAddress:
      signer === owner ? null : (signer.address.toLowerCase() as string | null),
    createdAt: "2026-01-01T00:00:00.000Z",
  };
}
const answer = (data: Record<string, unknown>) =>
  Response.json({
    success: true,
    data: { ...identity, receipt: null, streamRows: false, ...data },
  });

function readerOver(
  respond: () => Response | Promise<Response>,
  overrides: Partial<Parameters<typeof createCutoverReader>[0]> = {},
) {
  const fetch = vi.fn(async (_url: unknown, _init?: RequestInit) => respond());
  const authorize = vi.fn(async () => "Web3Signed proof");
  return {
    fetch,
    authorize,
    read: createCutoverReader({
      gatewayUrl: "https://gateway.test/",
      ownerAddress: owner.address,
      chainId,
      registryAddress,
      authorize,
      fetch: fetch as unknown as typeof globalThis.fetch,
      ...overrides,
    }),
  };
}

describe("cutover reader", () => {
  it("sends one signed read of the owner's status", async () => {
    const gateway = readerOver(() => answer({}));
    await expect(gateway.read()).resolves.toBe("unswitched");
    expect(gateway.authorize).toHaveBeenCalledWith(
      expect.objectContaining({
        aud: "https://gateway.test",
        uri: cutoverStatusUri(owner.address),
      }),
    );
    const [url, init] = gateway.fetch.mock.calls[0]!;
    expect(url).toBe(
      `https://gateway.test/v1/data/stream-cutover/status?ownerAddress=${owner.address.toLowerCase()}`,
    );
    expect(init).toMatchObject({
      headers: { Authorization: "Web3Signed proof" },
      cache: "no-store",
      redirect: "error",
    });
  });

  it.each([1, 2, 3])(
    "accepts an owner-signed receipt of policy %i",
    async (version) => {
      const receipt = await receiptOf(owner, version);
      await expect(readerOver(() => answer({ receipt })).read()).resolves.toBe(
        "switched",
      );
    },
  );

  it("accepts a server-signed receipt, with or without stream rows", async () => {
    const receipt = await receiptOf(server);
    for (const streamRows of [false, true])
      await expect(
        readerOver(() => answer({ receipt, streamRows })).read(),
      ).resolves.toBe("switched");
  });

  it("refuses a missing receipt that stream rows contradict", async () => {
    await expect(
      readerOver(() => answer({ streamRows: true })).read(),
    ).rejects.toThrow();
  });

  it("refuses a receipt that this account did not sign for this deployment", async () => {
    const good = await receiptOf();
    const bad: unknown[] = [
      { ...good, policyVersion: 2 },
      { ...good, chainId: [String(chainId)] },
      { ...good, chainId },
      await receiptOf(owner, 3, { chainId: 1480 }),
      await receiptOf(owner, 3, { registry: otherRegistry }),
      { ...(await receiptOf(stranger)), signerAddress: null },
      { ...(await receiptOf(stranger)), signerAddress: server.address },
      { ...good, signerAddress: undefined },
      { ...good, chainId: "1480" },
      { ...good, registryAddress: otherRegistry },
      { ...good, ownerAddress: stranger.address.toLowerCase() },
      { ...good, policyVersion: 1 },
      { ...good, policyVersion: "3" },
      { ...good, policyHash: HASHES[1] },
      { ...good, deadline: "1601" },
      { ...good, deadline: 1600 },
      { ...good, signature: "0x" },
      {},
      "receipt",
    ];
    for (const receipt of bad)
      await expect(
        readerOver(() => answer({ receipt })).read(),
        JSON.stringify(receipt),
      ).rejects.toThrow();
  });

  it("never reads an error, another identity or a malformed answer as a mode", async () => {
    const responses = [
      () => new Response("down", { status: 500 }),
      () => Response.json({ code: "server_revoked" }, { status: 403 }),
      () => Response.json({ code: "owner_cutover_not_found" }, { status: 404 }),
      () => new Response("<html>", { status: 200 }),
      () => Response.json({ success: false, data: null }),
      () => Response.json({ data: { ...identity, receipt: null } }),
      () => Response.json({ success: true, receipt: null }),
      () => answer({ receipt: undefined }),
      () => answer({ streamRows: undefined }),
      () => answer({ chainId: "1480" }),
      () => answer({ registryAddress: otherRegistry }),
      () => answer({ ownerAddress: stranger.address.toLowerCase() }),
      () => answer({ padding: "x".repeat(400_000) }),
      () => Promise.reject(new Error("offline")),
    ];
    for (const respond of responses)
      await expect(readerOver(respond).read()).rejects.toThrow();
  });

  it("sends nothing when the read cannot be signed, and ends a signer that hangs", async () => {
    const refused = readerOver(() => answer({}), {
      authorize: async () => {
        throw new Error("refused");
      },
    });
    await expect(refused.read()).rejects.toThrow("refused");
    expect(refused.fetch).not.toHaveBeenCalled();
    const hung = readerOver(() => answer({}), {
      authorize: () => new Promise(() => {}),
    });
    await expect(hung.read(20)).rejects.toThrow("timed out");
    const stop = new AbortController();
    const stopped = hung.read(5_000, stop.signal);
    stop.abort();
    await expect(stopped).rejects.toThrow("stopped");
  });
});
