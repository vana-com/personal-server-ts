import type { CiphertextReference } from "@opendatalabs/personal-server-ts-stream-sync";
import { assertCustodyCiphertext } from "./ciphertext-reference.js";
import {
  createStorageLifetimeReader,
  lifetimeObjectRequests,
  type StorageLifetime,
} from "./lifetime-objects.js";

export type { CiphertextReference } from "@opendatalabs/personal-server-ts-stream-sync";

/** One connection lifetime's immutable ciphertext objects. */
export interface LifetimeCustodyPort {
  create(
    reference: CiphertextReference,
    ciphertext: Uint8Array,
    signal?: AbortSignal,
  ): Promise<void>;
  /** Only a definitive 404 returns null. */
  get(
    reference: CiphertextReference,
    signal?: AbortSignal,
  ): Promise<Uint8Array | null>;
}

export function createStorageLifetimeCustody(
  input: StorageLifetime,
): LifetimeCustodyPort & { readonly storagePath: string } {
  const { send } = lifetimeObjectRequests(input);
  return {
    ...createStorageLifetimeReader(input),
    async create(reference, ciphertext, signal) {
      assertCustodyCiphertext(reference, ciphertext);
      const response = await send(
        "PUT",
        reference,
        [200, 201],
        signal,
        Uint8Array.from(ciphertext),
      );
      await response.body?.cancel();
    },
  };
}
