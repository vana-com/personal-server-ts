import { recoverMessageAddress, type Address } from "viem";
import { z } from "zod";
import type { RequestSigner } from "../signing/request-signer.js";
import { storageLifetimePath } from "./lifetime-custody.js";

const confirmationResponse = z.object({
  confirmation: z.object({
    type: z.literal("vana-storage.replication-erase.v1"),
    origin: z.string(),
    path: z.string(),
    removed: z.array(z.string()),
    marked: z.array(z.string()),
  }),
  signature: z.custom<`0x${string}`>(
    (value) => typeof value === "string" && /^0x[0-9a-fA-F]{130}$/.test(value),
  ),
});

export interface InventoriedCiphertext {
  /** Unprefixed SHA-256 of the sealed bytes. */
  readonly digest: string;
  /** A PUT succeeded or the registry independently names this object. */
  readonly uploaded: boolean;
}

export type EraseStorageLifetime = (
  lifetime: string,
  inventory: readonly InventoriedCiphertext[],
  signal?: AbortSignal,
) => Promise<number>;

/** Storage #47's owner-wallet DELETE and EIP-191 confirmation. */
export function createStorageLifetimeEraser(input: {
  readonly endpoint: string;
  readonly audience?: string;
  readonly chainId: number;
  readonly ownerAddress: Address;
  readonly ownerRequestSigner: RequestSigner;
  readonly storageEraseSigner: Address;
  readonly fetch?: typeof globalThis.fetch;
}): EraseStorageLifetime {
  const origin = new URL(input.endpoint).origin;
  const audience = input.audience ?? origin;
  async function request(path: string, signal?: AbortSignal) {
    signal?.throwIfAborted();
    const authorization = await input.ownerRequestSigner.signRequest({
      aud: audience,
      method: "DELETE",
      uri: path,
    });
    signal?.throwIfAborted();
    const res = await (input.fetch ?? globalThis.fetch)(new URL(path, origin), {
      method: "DELETE",
      headers: { Authorization: authorization },
      redirect: "error",
      signal,
    });
    if (res.status !== 200) {
      await res.body?.cancel();
      throw new Error(`Storage erase confirmation unavailable (${res.status})`);
    }
    const { confirmation, signature } = confirmationResponse.parse(
      await res.json(),
    );
    if (confirmation.origin !== audience || confirmation.path !== path)
      throw new Error(
        "Storage erase confirmation has a different origin or path",
      );
    // The response schema follows the order Storage uses to sign the JSON.
    const signer = await recoverMessageAddress({
      message: JSON.stringify(confirmation),
      signature,
    });
    if (signer.toLowerCase() !== input.storageEraseSigner.toLowerCase())
      throw new Error("Storage erase confirmation has the wrong signer");
    return confirmation;
  }

  return async (lifetime, inventory, signal) => {
    const path = storageLifetimePath({ ...input, lifetime });
    const belongs = (address: string) =>
      address.startsWith(`${path}/`) &&
      /^[0-9a-f]{64}$/.test(address.slice(path.length + 1));
    const { removed, marked } = await request(path, signal);
    const covered = new Set([...removed, ...marked]);
    if (![...covered].every(belongs))
      throw new Error("Storage erase confirmation names a different lifetime");
    const deleted = new Set(removed);

    const missing = inventory.filter(
      ({ digest }) => !covered.has(`${path}/${digest}`),
    );
    if (missing.some(({ uploaded }) => uploaded))
      throw new Error(
        "Storage erase confirmation is missing an uploaded address",
      );

    // The lifetime is fenced. A crash can leave a locally recorded address
    // that never reached Storage's inventory. Ask for an exact marker for it.
    for (const { digest } of missing) {
      const address = `${path}/${digest}`;
      if (!belongs(address)) throw new Error("Invalid erase inventory digest");
      const exact = await request(address, signal);
      const addresses = [...exact.removed, ...exact.marked];
      if (!addresses.length || addresses.some((value) => value !== address))
        throw new Error(
          "Storage erase confirmation is missing the exact address",
        );
      for (const value of exact.removed) deleted.add(value);
    }
    return deleted.size;
  };
}
