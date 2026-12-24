import type { CiphertextReference } from "@opendatalabs/personal-server-ts-stream-sync";
import { AdditionsBudget, readBoundedResponse } from "../additions/budget.js";
import type { RequestSigner } from "../signing/request-signer.js";
import { settleFailure } from "../storage/adapters/throttle.js";
import { assertCustodyCiphertext } from "./ciphertext-reference.js";
import {
  lifetimeObjectUri,
  storageLifetimePath,
} from "./replication-read-uris.js";

export interface StorageLifetime {
  readonly endpoint: string;
  readonly audience?: string;
  readonly chainId: number;
  readonly ownerAddress: `0x${string}`;
  /** Exact Gateway control scope. Its digest is a legal Storage path segment. */
  readonly lifetime: string;
  readonly requestSigner: RequestSigner;
  readonly fetch?: typeof globalThis.fetch;
}

/** Sends one signed request for one object; the caller reads the status. */
export function lifetimeObjectRequests(input: StorageLifetime) {
  const origin = new URL(input.endpoint).origin;
  const storagePath = storageLifetimePath(input);
  return {
    storagePath,
    async send(
      method: string,
      reference: CiphertextReference,
      expected: readonly number[],
      signal?: AbortSignal,
      body?: Uint8Array<ArrayBuffer>,
    ): Promise<Response> {
      if (
        !/^0x[0-9a-f]{64}$/.test(reference.cipherSha256) ||
        !Number.isSafeInteger(reference.sizeBytes) ||
        reference.sizeBytes < 1
      )
        throw new Error("Invalid replication ciphertext reference");
      const uri = lifetimeObjectUri(storagePath, reference.cipherSha256);
      signal?.throwIfAborted();
      const authorization = await input.requestSigner.signRequest({
        aud: input.audience ?? origin,
        uri,
        method,
        ...(body && { body }),
      });
      signal?.throwIfAborted();
      const response = await (input.fetch ?? globalThis.fetch)(
        new URL(uri, origin),
        {
          method,
          headers: {
            Authorization: authorization,
            ...(body && {
              "Content-Type": "application/octet-stream",
              "X-Ciphertext-Length": String(reference.sizeBytes),
            }),
          },
          body,
          signal,
          redirect: "error",
        },
      );
      if (!expected.includes(response.status)) {
        const retryAfterMs = await settleFailure(response);
        throw Object.assign(
          new Error(
            `Replication Storage ${method} failed (${response.status})`,
          ),
          {
            status: response.status,
            ...(retryAfterMs === undefined ? {} : { retryAfterMs }),
          },
        );
      }
      return response;
    },
  };
}

/** Reads one connection lifetime's ciphertext objects, and changes none. */
export function createStorageLifetimeReader(input: StorageLifetime) {
  const { storagePath, send } = lifetimeObjectRequests(input);
  return {
    storagePath,
    /** Only a definitive 404 returns null. */
    async get(
      reference: CiphertextReference,
      signal?: AbortSignal,
    ): Promise<Uint8Array | null> {
      const response = await send("GET", reference, [200, 404], signal);
      if (response.status === 404) {
        await response.body?.cancel();
        return null;
      }
      // Account for the retained chunks and their contiguous copy.
      const budget = Object.assign(
        new AdditionsBudget(2 * reference.sizeBytes, undefined, signal),
        { maxResponseBytes: reference.sizeBytes },
      );
      const ciphertext = await readBoundedResponse(response, budget);
      assertCustodyCiphertext(reference, ciphertext);
      return ciphertext;
    },
  };
}
