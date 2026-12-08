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

it("requires a pinned Storage signature and coverage for the same lifetime on retry", async () => {
  const { privateKeyToAccount } = await import("viem/accounts");
  const signer = privateKeyToAccount(`0x${"11".repeat(32)}`);
  const other = privateKeyToAccount(`0x${"22".repeat(32)}`);
  const origin = "https://storage.example";
  const lifetime = "pdpp.example~0000000000000001";
  const path = `/v1/chains/1480/replication-v1/${ownerAddress}/${ciphertextSha256(new TextEncoder().encode(lifetime)).slice(2)}`;
  const address = `${path}/${reference.cipherSha256.slice(2)}`;
  const signRequest = vi.fn(async () => "owner-signed");
  let calls = 0;
  const erase = createStorageLifetimeEraser({
    endpoint: origin,
    chainId: 1480,
    ownerAddress,
    ownerRequestSigner: { signRequest },
    storageEraseSigner: signer.address,
    async fetch(input, init) {
      expect(new URL(String(input)).pathname).toBe(path);
      expect(init).toMatchObject({ method: "DELETE", redirect: "error" });
      calls++;
      if (calls === 1) throw new Error("lost reply");
      const confirmation = {
        type: "vana-storage.replication-erase.v1",
        origin,
        path,
        removed: [],
        marked: calls === 2 ? [] : [address],
      };
      const signature = await (calls === 3 ? other : signer).signMessage({
        message: JSON.stringify(confirmation),
      });
      return Response.json({ confirmation, signature });
    },
  });
  const inventory = [
    { digest: reference.cipherSha256.slice(2), uploaded: true },
  ];
  await expect(erase(lifetime, inventory)).rejects.toThrow("lost reply");
  await expect(erase(lifetime, inventory)).rejects.toThrow(/missing/i);
  await expect(erase(lifetime, inventory)).rejects.toThrow(/signer/i);
  await expect(erase(lifetime, inventory)).resolves.toBe(0);
  expect(signRequest.mock.calls).toEqual(
    Array.from({ length: 4 }, () => [
      { aud: origin, uri: path, method: "DELETE" },
    ]),
  );
});

it("requires an exact marker when a locally inventoried PUT never reached Storage", async () => {
  const { privateKeyToAccount } = await import("viem/accounts");
  const signer = privateKeyToAccount(`0x${"11".repeat(32)}`);
  const origin = "https://storage.example";
  const lifetime = "pdpp.example~0000000000000001";
  const digest = reference.cipherSha256.slice(2);
  const paths: string[] = [];
  const erase = createStorageLifetimeEraser({
    endpoint: origin,
    chainId: 1480,
    ownerAddress,
    ownerRequestSigner: { signRequest: async () => "owner-signed" },
    storageEraseSigner: signer.address,
    async fetch(input) {
      const path = new URL(String(input)).pathname;
      paths.push(path);
      if (paths.length === 1)
        return Response.json({ status: "erasing" }, { status: 202 });
      const confirmation = {
        type: "vana-storage.replication-erase.v1",
        origin,
        path,
        removed: [],
        marked: path.endsWith(`/${digest}`) ? [path] : [],
      };
      return Response.json({
        confirmation,
        signature: await signer.signMessage({
          message: JSON.stringify(confirmation),
        }),
      });
    },
  });
  const inventory = [{ digest, uploaded: false }];
  await expect(erase(lifetime, inventory)).rejects.toThrow(/202/);
  await expect(erase(lifetime, inventory)).resolves.toBe(0);
  expect(paths).toEqual([paths[0], paths[0], `${paths[0]}/${digest}`]);
});
