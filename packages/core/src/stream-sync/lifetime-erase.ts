import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex } from "@noble/hashes/utils";
import { recoverMessageAddress, type Address } from "viem";
import { z } from "zod";
import { AdditionsBudget, readBoundedJson } from "../additions/budget.js";
import type { RequestSigner } from "../signing/request-signer.js";
import { retryAfterMsOf } from "../storage/adapters/throttle.js";
import { storageLifetimePath } from "./lifetime-custody.js";

const digest = z.string().regex(/^[0-9a-f]{64}$/);
const listHash = z.string().regex(/^0x[0-9a-f]{64}$/);
const signedStatement = z.object({
  statement: z.object({
    type: z.literal("vana-storage/replication-erase-v2"),
    origin: z.string(),
    path: z.string(),
    removedCount: z.number().int().nonnegative(),
    markedCount: z.number().int().nonnegative(),
    removedSha256: listHash,
    markedSha256: listHash,
  }),
  signature: z.custom<`0x${string}`>(
    (value) => typeof value === "string" && /^0x[0-9a-fA-F]{130}$/.test(value),
  ),
});
const page = z.object({
  addresses: z.array(digest),
  next: z.string().min(1).nullable(),
});
const encoder = new TextEncoder();
// Bound each listing below a phone bridge frame and allow over 15,000 digests
// plus the JSON envelope. Inventory size never increases this memory budget.
const maxPageBytes = 1024 * 1024;

export class StorageEraseRefusedError extends Error {
  constructor(readonly status: number) {
    super(`Storage erase refused (HTTP ${status})`);
    this.name = "StorageEraseRefusedError";
  }
}

export type EraseStorageLifetime = (
  lifetime: string,
  inventory: AsyncIterable<string>,
  signal?: AbortSignal,
) => Promise<number>;

async function waitForProgress(response: Response, signal?: AbortSignal) {
  const delay = await retryAfterMsOf(response);
  if (!delay) return;
  signal?.throwIfAborted();
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", abort);
      resolve();
    }, delay);
    function abort() {
      clearTimeout(timer);
      reject(signal?.reason);
    }
    signal?.addEventListener("abort", abort, { once: true });
  });
}

/** Verify Storage's fixed-size signed statement and stream its address lists. */
export function createStorageLifetimeEraser(input: {
  readonly endpoint: string;
  readonly audience?: string;
  readonly chainId: number;
  readonly ownerAddress: Address;
  readonly ownerRequestSigner: RequestSigner;
  readonly storageEraseSigner: Address;
  readonly fetch?: typeof globalThis.fetch;
}): EraseStorageLifetime {
  const endpoint = new URL(input.endpoint).origin;
  const origin = input.audience ?? endpoint;

  return async (lifetime, inventory, signal) => {
    const path = storageLifetimePath({ ...input, lifetime });
    const readJson = (res: Response) =>
      readBoundedJson(
        res,
        new AdditionsBudget(2 * maxPageBytes, undefined, signal),
      );
    async function request(method: "GET" | "DELETE", query?: URLSearchParams) {
      signal?.throwIfAborted();
      const authorization = await input.ownerRequestSigner.signRequest({
        aud: origin,
        method,
        uri: path,
      });
      signal?.throwIfAborted();
      const url = new URL(path, endpoint);
      if (query) url.search = query.toString();
      const res = await (input.fetch ?? globalThis.fetch)(url, {
        method,
        headers: { Authorization: authorization },
        redirect: "error",
        signal,
      });
      if (res.status === 200 || (method === "DELETE" && res.status === 202))
        return res;
      await res.body?.cancel();
      if (
        res.status >= 400 &&
        res.status < 500 &&
        res.status !== 408 &&
        res.status !== 429
      )
        throw new StorageEraseRefusedError(res.status);
      throw new Error(
        `Storage erase evidence unavailable (HTTP ${res.status})`,
      );
    }

    let response = await request("DELETE");
    while (response.status === 202) {
      await waitForProgress(response, signal);
      response = await request("DELETE");
    }
    const { statement, signature } = signedStatement.parse(
      await readJson(response),
    );
    if (statement.origin !== origin || statement.path !== path)
      throw new Error("Storage erase statement has a different origin or path");
    // The schema emits the exact field order of the canonical signed JSON.
    const signer = await recoverMessageAddress({
      message: JSON.stringify(statement),
      signature,
    });
    if (signer.toLowerCase() !== input.storageEraseSigner.toLowerCase())
      throw new Error("Storage erase statement has the wrong signer");

    async function* addresses(list: "marked" | "removed") {
      const expectedCount =
        list === "marked" ? statement.markedCount : statement.removedCount;
      const expectedHash =
        list === "marked" ? statement.markedSha256 : statement.removedSha256;
      const hash = sha256.create();
      let count = 0;
      let previous = "";
      let cursor: string | null = null;
      do {
        const query = new URLSearchParams({ erasure: list });
        if (cursor !== null) query.set("cursor", cursor);
        const batch = page.parse(await readJson(await request("GET", query)));
        if (
          batch.next !== null &&
          (batch.addresses.length === 0 || batch.next === cursor)
        )
          throw new Error(`Storage erase ${list} pagination made no progress`);
        for (const address of batch.addresses) {
          if (address <= previous || ++count > expectedCount)
            throw new Error(
              `Storage erase ${list} addresses are out of order or exceed the signed count`,
            );
          hash.update(encoder.encode(address + "\n"));
          previous = address;
          yield address;
        }
        cursor = batch.next;
      } while (cursor !== null);
      if (
        count !== expectedCount ||
        `0x${bytesToHex(hash.digest())}` !== expectedHash
      )
        throw new Error(
          `Storage erase ${list} list differs from the signed statement`,
        );
    }

    const local = inventory[Symbol.asyncIterator]();
    const removed = addresses("removed");
    try {
      let expected = await local.next();
      let deleted = await removed.next();
      for await (const mark of addresses("marked")) {
        if (!expected.done && expected.value < mark)
          throw new Error(
            "Storage erase statement is missing an inventoried address",
          );
        if (!deleted.done && deleted.value < mark)
          throw new Error(
            "Storage erase statement is missing a removed address from the marked list",
          );
        if (!expected.done && expected.value === mark)
          expected = await local.next();
        if (!deleted.done && deleted.value === mark)
          deleted = await removed.next();
      }
      if (!expected.done || !deleted.done)
        throw new Error(
          "Storage erase statement is missing an inventoried or removed address",
        );
      return statement.removedCount;
    } finally {
      await local.return?.();
      await removed.return(undefined);
    }
  };
}
