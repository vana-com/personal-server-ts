import { AdditionsBudget, readBoundedResponse } from "../additions/budget.js";
import type { RequestSigner } from "../signing/request-signer.js";
import type { CiphertextReference } from "@opendatalabs/personal-server-ts-stream-sync";
import { settleFailure } from "../storage/adapters/throttle.js";
import { ciphertextSha256 } from "./log-metadata.js";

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

export function ciphertextReference(
  ciphertext: Uint8Array,
): CiphertextReference {
  return {
    cipherSha256: ciphertextSha256(ciphertext),
    sizeBytes: ciphertext.byteLength,
  };
}

export function assertCustodyCiphertext(
  reference: CiphertextReference,
  ciphertext: Uint8Array,
) {
  if (
    reference.sizeBytes < 1 ||
    ciphertext.byteLength !== reference.sizeBytes ||
    ciphertextSha256(ciphertext) !== reference.cipherSha256
  )
    throw new Error("Replication ciphertext differs from its length or digest");
}

export function storageLifetimePath(input: {
  readonly chainId: number;
  readonly ownerAddress: `0x${string}`;
  readonly lifetime: string;
}): string {
  if (!/^0x[0-9a-fA-F]{40}$/.test(input.ownerAddress))
    throw new Error("Invalid replication owner address");
  if (!Number.isSafeInteger(input.chainId) || input.chainId < 1)
    throw new Error("Invalid replication chain");
  if (!input.lifetime) throw new Error("Missing replication lifetime");
  const lifetimeKey = ciphertextSha256(
    new TextEncoder().encode(input.lifetime),
  ).slice(2);
  return `/v1/chains/${input.chainId}/replication-v1/${input.ownerAddress.toLowerCase()}/${lifetimeKey}`;
}

export function createStorageLifetimeCustody(input: {
  readonly endpoint: string;
  readonly audience?: string;
  readonly chainId: number;
  readonly ownerAddress: `0x${string}`;
  /** Exact Gateway control scope. Its digest is a legal Storage path segment. */
  readonly lifetime: string;
  readonly requestSigner: RequestSigner;
  readonly fetch?: typeof globalThis.fetch;
}): LifetimeCustodyPort & { readonly storagePath: string } {
  const origin = new URL(input.endpoint).origin;
  const prefix = storageLifetimePath(input);
  async function request(
    method: "GET" | "PUT",
    reference: CiphertextReference,
    signal?: AbortSignal,
    body?: Uint8Array<ArrayBuffer>,
  ) {
    if (
      !/^0x[0-9a-f]{64}$/.test(reference.cipherSha256) ||
      !Number.isSafeInteger(reference.sizeBytes) ||
      reference.sizeBytes < 1
    )
      throw new Error("Invalid replication ciphertext reference");
    const uri = `${prefix}/${reference.cipherSha256.slice(2)}`;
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
    const expected =
      method === "PUT"
        ? response.status === 201 || response.status === 200
        : response.status === 200 || response.status === 404;
    if (!expected) {
      const retryAfterMs = await settleFailure(response);
      throw Object.assign(
        new Error(`Replication Storage ${method} failed (${response.status})`),
        {
          status: response.status,
          ...(retryAfterMs === undefined ? {} : { retryAfterMs }),
        },
      );
    }
    return response;
  }
  return {
    storagePath: prefix,
    async create(reference, ciphertext, signal) {
      assertCustodyCiphertext(reference, ciphertext);
      const response = await request(
        "PUT",
        reference,
        signal,
        Uint8Array.from(ciphertext),
      );
      await response.body?.cancel();
    },
    async get(reference, signal) {
      const response = await request("GET", reference, signal);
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
