import type { RequestSigner } from "../signing/request-signer.js";
import { expect, it, vi } from "vitest";
import { ciphertextSha256 } from "./log-metadata.js";
import { createStorageLifetimeCustody } from "./lifetime-custody.js";
import { createStorageLifetimeEraser } from "./lifetime-erase.js";

const ciphertext = new Uint8Array([1, 2, 3, 4]);
const reference = {
  cipherSha256: ciphertextSha256(ciphertext),
  sizeBytes: ciphertext.byteLength,
};
const ownerAddress = "0x1234567890abcdef1234567890abcdef12345678";

function custody(endpoint: typeof fetch) {
  const signRequest = vi.fn(async () => "signed");
  const port = createStorageLifetimeCustody({
    endpoint: "https://storage.example",
    chainId: 1480,
    ownerAddress,
    lifetime: "pdpp.example~0000000000000001",
    requestSigner: { signRequest },
    fetch: endpoint,
  });
  return { port, signRequest };
}

it("creates and retries ciphertext at the same lifetime and digest address", async () => {
  const transport = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(new Response(null, { status: 201 }))
    .mockResolvedValueOnce(new Response(null, { status: 200 }));
  const { port, signRequest } = custody(transport);
  await port.create(reference, ciphertext);
  await port.create(reference, ciphertext);

  const [url, init] = transport.mock.calls[0]!;
  const path = new URL(String(url)).pathname;
  expect(path).toMatch(
    new RegExp(
      `^/v1/chains/1480/replication-v1/${ownerAddress}/[a-f0-9]{64}/${reference.cipherSha256.slice(2)}$`,
    ),
  );
  expect(new Headers(init?.headers).get("X-Ciphertext-Length")).toBe("4");
  expect(init).toMatchObject({
    method: "PUT",
    body: ciphertext,
    redirect: "error",
  });
  expect(signRequest).toHaveBeenCalledWith({
    aud: "https://storage.example",
    uri: path,
    method: "PUT",
    body: ciphertext,
  });
  expect(transport.mock.calls[1]![0]).toEqual(url);
});

it("refuses a length or digest mismatch before upload and checks the bytes on read", async () => {
  const transport = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(new Response(new Uint8Array([4, 3, 2, 1])))
    .mockResolvedValueOnce(new Response(ciphertext))
    .mockResolvedValueOnce(new Response(null, { status: 404 }));
  const { port } = custody(transport);
  await expect(
    port.create({ ...reference, sizeBytes: 5 }, ciphertext),
  ).rejects.toThrow(/ciphertext/i);
  await expect(
    port.create(reference, new Uint8Array([4, 3, 2, 1])),
  ).rejects.toThrow(/ciphertext/i);
  expect(transport).not.toHaveBeenCalled();

  await expect(port.get(reference)).rejects.toThrow(/ciphertext/i);
  await expect(port.get(reference)).resolves.toEqual(ciphertext);
  await expect(port.get(reference)).resolves.toBeNull();
});

it("propagates storage rejection without treating an existing conflict as success", async () => {
  const transport = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(new Response(null, { status: 409 }))
    .mockResolvedValueOnce(new Response(null, { status: 410 }))
    .mockResolvedValueOnce(new Response(null, { status: 503 }));
  const { port } = custody(transport);
  await expect(port.create(reference, ciphertext)).rejects.toThrow(/409/);
  await expect(port.create(reference, ciphertext)).rejects.toThrow(/410/);
  await expect(port.get(reference)).rejects.toThrow(/503/);
});

const origin = "https://storage-audience.example";
const lifetime = "pdpp.example~0000000000000001";
const digest = reference.cipherSha256.slice(2);
const earlier = "0".repeat(64);
const path = `/v1/chains/1480/replication-v1/${ownerAddress}/${ciphertextSha256(new TextEncoder().encode(lifetime)).slice(2)}`;

const between = "0".repeat(63) + "1";
const after = "f".repeat(64);

const hashList = (addresses: readonly string[]) =>
  ciphertextSha256(
    new TextEncoder().encode(addresses.map((a) => a + "\n").join("")),
  );
const inventory = async function* (addresses: readonly string[]) {
  yield* addresses;
};

it.each([
  "verified",
  "neverStored",
  "signer",
  "origin",
  "path",
  "hash",
  "order",
  "subset",
  "refused",
] as const)(
  "verifies paginated erase statements and classifies %s evidence",
  async (scenario) => {
    const { privateKeyToAccount } = await import("viem/accounts");
    const signer = privateKeyToAccount(`0x${"11".repeat(32)}`);
    const other = privateKeyToAccount(`0x${"22".repeat(32)}`);
    const marked = scenario === "order" ? [digest, earlier] : [earlier, digest];
    const removed = [scenario === "subset" ? "f".repeat(64) : digest];
    const statement = {
      type: "vana-storage/replication-erase-v2",
      origin: scenario === "origin" ? "https://other.example" : origin,
      path: scenario === "path" ? path + "0" : path,
      removedCount: removed.length,
      markedCount: marked.length,
      removedSha256: hashList(removed),
      markedSha256: hashList(scenario === "hash" ? [] : marked),
    };
    const requests: string[] = [];
    const signRequest = vi.fn<RequestSigner["signRequest"]>(
      async () => "owner-signed",
    );
    const erase = createStorageLifetimeEraser({
      endpoint: "https://storage.example",
      audience: origin,
      chainId: 1480,
      ownerAddress,
      ownerRequestSigner: { signRequest },
      storageEraseSigner: signer.address,
      async fetch(input, init) {
        const url = new URL(String(input));
        requests.push(init!.method!);
        expect(url.pathname).toBe(path);
        expect(init).toMatchObject({ redirect: "error" });
        if (scenario === "refused") return new Response(null, { status: 403 });
        if (requests.length === 1)
          return Response.json(
            { state: "in_progress", marked: 0, remaining: null },
            { status: 202, headers: { "Retry-After": "0" } },
          );
        if (init!.method === "DELETE")
          return Response.json({
            statement,
            signature: await (
              scenario === "signer" ? other : signer
            ).signMessage({ message: JSON.stringify(statement) }),
          });
        if (url.searchParams.get("erasure") === "removed")
          return Response.json({ addresses: removed, next: null });
        const second = url.searchParams.get("cursor") === "next";
        return Response.json({
          addresses: [marked[second ? 1 : 0]],
          next: second ? null : "next",
        });
      },
    });
    expect(between > earlier && between < digest).toBe(true);
    const result = erase(
      lifetime,
      inventory(
        scenario === "neverStored" ? [between, digest, after] : [digest],
      ),
    );
    if (scenario === "verified" || scenario === "neverStored") {
      // Storage never admitted these two: the signed statement proves the
      // lifetime is fenced, so they do not block confirmation.
      await expect(result).resolves.toEqual({
        removed: 1,
        neverStored: scenario === "neverStored" ? [between, after] : [],
      });
      expect(requests).toEqual(["DELETE", "DELETE", "GET", "GET", "GET"]);
      expect(signRequest.mock.calls.map(([input]) => input)).toEqual(
        requests.map((method) => ({ aud: origin, method, uri: path })),
      );
    } else if (scenario === "refused") {
      await expect(result).rejects.toMatchObject({
        name: "StorageEraseRefusedError",
        status: 403,
      });
      expect(requests).toEqual(["DELETE"]);
    } else {
      await expect(result).rejects.toThrow(/Storage erase/);
    }
  },
);
