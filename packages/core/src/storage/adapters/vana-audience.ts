import { buildWeb3SignedHeader } from "@opendatalabs/vana-sdk/browser";
import type { ServerAccount } from "../../keys/server-account.js";
import { StoredBlobConflictError, type StorageAdapter } from "./interface.js";
import { parseRetryAfterHeader } from "../../stream-sync/storage-retry.js";
import { settleFailure } from "./throttle.js";
import {
  createRateLimitPolicyFeed,
  type RateLimitPolicyFeed,
} from "./rate-limit-policy.js";

/**
 * The `Authorization` value for one GET or HEAD of `url`, a blob URL inside
 * the adapter's namespace. Storage binds the claim to the method and path, so
 * a GET claim never authorizes the HEAD of the same URL, nor another blob.
 * `signal` cancels the signing; an authorizer that ignores it is raced.
 */
export type StorageReadAuthorizer = (request: {
  method: "GET" | "HEAD";
  url: string;
  signal?: AbortSignal;
}) => Promise<string>;

/** A signer that can stop when the caller gives up (`signMessageBounded`). */
export type VanaBlobSigner = Pick<ServerAccount, "signMessage"> & {
  signMessageBounded?(
    message: string,
    signal?: AbortSignal,
  ): Promise<`0x${string}`>;
};

interface VanaBlobNamespace {
  endpoint: string;
  audience: string;
  chainId: number;
  owner: string;
  signer: VanaBlobSigner;
}

/** Rejects with the signal's reason once it aborts; otherwise settles as `work`. */
export function raceAbort<T>(work: Promise<T>, signal?: AbortSignal) {
  if (!signal) return work;
  return new Promise<T>((resolve, reject) => {
    const abort = () => reject(signal.reason);
    if (signal.aborted) return abort();
    signal.addEventListener("abort", abort, { once: true });
    work
      .then(resolve, reject)
      .finally(() => signal.removeEventListener("abort", abort));
  });
}

/**
 * The URL layout and Web3Signed authorization of one owner's blobs. A host
 * that moves the bytes itself (PS-Lite native transfers) signs with this, so
 * its requests match the adapter below.
 */
export function vanaBlobRequests(input: VanaBlobNamespace) {
  const prefix = `${input.endpoint}/v1/chains/${input.chainId}/blobs/${input.owner}/`;
  function validate(url: string) {
    const parsed = new URL(url);
    if (!parsed.href.startsWith(prefix) || /%(?:2f|5c)/i.test(parsed.pathname))
      throw new Error("Blob URL does not match configured namespace");
    return parsed;
  }
  return {
    urlForKey: (key: string) =>
      prefix + key.split("/").map(encodeURIComponent).join("/"),
    validate,
    authorization: (
      method: "PUT" | "GET" | "DELETE",
      url: string,
      body?: Uint8Array,
    ) =>
      buildWeb3SignedHeader({
        aud: input.audience,
        method,
        uri: validate(url).pathname,
        body,
        signMessage: (message) => input.signer.signMessage(message),
      }),
    /**
     * A read claim with the SDK's default lifetime, the same as this signer's
     * PUT, GET and DELETE claims, so every request of one adapter tolerates
     * the same clock skew.
     */
    authorizeRead: (async ({ method, url, signal }) => {
      const uri = validate(url).pathname;
      signal?.throwIfAborted();
      const { signMessageBounded } = input.signer;
      return raceAbort(
        buildWeb3SignedHeader({
          aud: input.audience,
          method,
          uri,
          signMessage: (message) =>
            signMessageBounded
              ? signMessageBounded.call(input.signer, message, signal)
              : input.signer.signMessage(message),
        }),
        signal,
      );
    }) satisfies StorageReadAuthorizer,
  };
}

/** SDK 3.x couples routing and authentication origins. This adapter supplies the
 * explicit audience needed by preview workers without rewriting a signed claim. */
export function createAudienceVanaAdapter(
  input: VanaBlobNamespace & { feed?: RateLimitPolicyFeed },
): StorageAdapter {
  const { urlForKey, validate, authorization: sign } = vanaBlobRequests(input);
  const feed = input.feed ?? createRateLimitPolicyFeed();
  async function request(
    url: string,
    method: "PUT" | "GET" | "DELETE",
    body?: Uint8Array,
    signal?: AbortSignal,
  ) {
    const parsed = validate(url);
    const authorization = await sign(method, url, body);
    const response = await feed.fetch(parsed.href, {
      method,
      headers: {
        authorization,
        ...(body ? { "content-type": "application/octet-stream" } : {}),
      },
      body: body ? Uint8Array.from(body) : undefined,
      redirect: "error",
      ...(signal ? { signal } : {}),
    });
    if (!response.ok && response.status !== 404) {
      const retryAfterMs = await settleFailure(response);
      if (method === "PUT" && response.status === 409)
        throw new StoredBlobConflictError(new URL(url).pathname);
      throw Object.assign(
        new Error(`Storage ${method} failed (${response.status})`),
        retryAfterMs === undefined ? {} : { retryAfterMs },
      );
    }
    return response;
  }
  return {
    urlForKey,
    onRateLimitPolicy: feed.subscribe,
    async upload(key, bytes, signal) {
      const url = urlForKey(key);
      const response = await request(url, "PUT", bytes, signal);
      await response.body?.cancel();
      if (!response.ok) throw new Error("Storage upload not found");
      return url;
    },
    async download(url, signal) {
      const response = await request(url, "GET", undefined, signal);
      if (!response.ok) {
        await response.body?.cancel();
        throw new Error("Storage blob not found");
      }
      return new Uint8Array(await response.arrayBuffer());
    },
    async delete(url) {
      const response = await request(url, "DELETE");
      await response.body?.cancel();
      return response.ok;
    },
    async exists(url, signal) {
      validate(url);
      const response = await feed.fetch(url, {
        method: "HEAD",
        redirect: "error",
        ...(signal ? { signal } : {}),
      });
      await response.body?.cancel();
      if (response.status === 404) return false;
      if (!response.ok)
        throw Object.assign(
          new Error(`Storage probe failed (${response.status})`),
          {
            retryAfterMs: parseRetryAfterHeader(
              response.headers.get("retry-after"),
              Date.now(),
            ),
          },
        );
      return true;
    },
  };
}
