import { readBoundedResponse } from "../../additions/budget.js";
import { createVanaStorageProvider } from "@opendatalabs/vana-sdk/browser";
import { StorageError } from "@opendatalabs/vana-sdk/storage/index";
import { ServerSigningUnavailableError } from "../../errors/catalog.js";
import type { ServerConfig } from "../../schemas/server-config.js";
import type { ServerAccount } from "../../keys/server-account.js";
import type { BoundedStorageAdapter, StorageAdapter } from "./interface.js";
import {
  createAudienceVanaAdapter,
  vanaBlobRequests,
  type StorageReadAuthorizer,
} from "./vana-audience.js";
import { createSdkStorageAdapter } from "./sdk.js";
import {
  settleFailure,
  throttleAwareFetch,
  throttleError,
} from "./throttle.js";
import {
  createRateLimitPolicyFeed,
  type RateLimitPolicyFeed,
} from "./rate-limit-policy.js";
import { parseRetryAfterHeader } from "../../stream-sync/storage-retry.js";
import type { Logger } from "../../logger/index.js";
import { readClaims, type ReadClaim } from "./vana-read-claims.js";

// Default endpoint baked into the SDK's vana-storage provider; mirrored here
// so urlForKey resolves to the same host the provider uploads to when no
// explicit apiUrl is configured.
const DEFAULT_VANA_STORAGE_ENDPOINT = "https://storage.vana.org";
const GET_METHOD = "GET";
const DOWNLOAD_ERROR = "DOWNLOAD_ERROR";
const DOWNLOAD_FAILED = "DOWNLOAD_FAILED";
const VANA_STORAGE = "vana-storage";
const ENCODED_PATH_SEPARATOR_PATTERN = /%(?:2f|5c)/i;

/** Storage base URL the sync adapter targets (config override or SDK default). */
export function resolveVanaStorageEndpoint(config: ServerConfig): string {
  return (
    config.storage.config.vana?.apiUrl ?? DEFAULT_VANA_STORAGE_ENDPOINT
  ).replace(/\/+$/, "");
}

/**
 * How this adapter authorizes the reads it sends itself. Required: a caller
 * must say what its server account is, so the compiler finds every site.
 * - `serverAccountKind: "server-key"`: `serverAccount` is a key this host holds
 *   (the desktop/cloud server account, the PS-Lite server key, a script's
 *   key). Signing is local and cheap, so it also signs HEAD probes and bounded
 *   GETs.
 * - `serverAccountKind: "owner-signer"`: a host-mediated owner signer. HEAD
 *   probes and bounded GETs stay unsigned, so a probe never costs an owner
 *   signature; only the SDK's GET is signed.
 * - `readOnly`: a host that holds no signing key (the enclave sandbox). Every
 *   read is authorized by `authorizeRead`; uploads and deletes are unavailable.
 *   A read that cannot be signed goes out unsigned, as `readClaims` says,
 *   unless `onSigningFailure` is `"refuse"`: then nothing is sent, and the read
 *   fails with `StorageReadNotSignedError`.
 * The SDK's own GET, PUT and DELETE are signed with `serverAccount` unless
 * `readOnly`. A JavaScript caller that passes neither gets the
 * `"owner-signer"` behaviour (unsigned probes and bounded GETs).
 */
export type StorageReadSigning =
  | {
      serverAccountKind: "server-key" | "owner-signer";
      readOnly?: undefined;
    }
  | {
      readOnly: {
        authorizeRead: StorageReadAuthorizer;
        /** Default `"read-unsigned"`. */
        onSigningFailure?: "read-unsigned" | "refuse";
      };
      serverAccountKind?: undefined;
    };

export function createVanaSyncStorageAdapter(
  params: {
    config: ServerConfig;
    serverOwner: `0x${string}`;
    serverAccount: Pick<ServerAccount, "address" | "signMessage">;
    /** Where a read signing failure is reported (rate limited). Default console. */
    logger?: Pick<Logger, "warn">;
    /** Authentication origin, independently of a preview routing endpoint. */
    audience?: string;
    /**
     * The transport for every storage request (PUT, GET, HEAD, DELETE). A Node
     * host passes one that reuses connections; the default is `globalThis.fetch`.
     */
    fetch?: typeof fetch;
  } & StorageReadSigning,
): BoundedStorageAdapter {
  if (params.readOnly)
    return createVanaReadOnlyStorageAdapter({
      ...params,
      readOnly: params.readOnly,
    });
  const endpoint = resolveVanaStorageEndpoint(params.config);
  // The SDK's vana-storage provider lowercases the owner before building the
  // blob path (and its URL validator compares against the lowercased form),
  // so urlForKey MUST lowercase too or the reconstructed download URL won't
  // match the uploaded blob's key.
  // serverOwner is already a 0x-hex address; lowercasing preserves that, but
  // .toLowerCase() widens to string. vana-sdk 3.14.0 types the provider's
  // ownerAddress as `0x${string}`, so re-narrow to the known-hex form.
  const owner = params.serverOwner.toLowerCase() as `0x${string}`;
  // Storage blob paths are scoped by the protocol chain id so data for the same
  // owner/scope/version never collides across networks. The chain id is the
  // gateway's — it is never inferred from the storage host (apiUrl), which
  // selects the product host independently.
  const chainId = params.config.gateway.chainId;

  // enclave sandbox --> GET / HEAD signed by the agent RPC -> vana-storage
  // desktop/cloud ---> PUT / GET / HEAD / DELETE signed ----> vana-storage
  const blobPrefix = `${endpoint}/v1/chains/${chainId}/blobs/${owner}/`;
  const feed = createRateLimitPolicyFeed(params.fetch);
  // Storage verifies `aud` against its own origin, which a preview routing
  // endpoint does not share: the explicit audience wins over the endpoint.
  const claim = readClaims({
    authorize:
      params.serverAccountKind === "server-key"
        ? vanaBlobRequests({
            endpoint,
            audience: params.audience ?? endpoint,
            chainId,
            owner,
            signer: params.serverAccount,
          }).authorizeRead
        : undefined,
    failClosed: false,
    ...(params.logger ? { logger: params.logger } : {}),
  });
  const downloadBounded = boundedBlobDownload(blobPrefix, feed.fetch, claim);
  const exists = headProbe(blobPrefix, feed.fetch, claim);
  const sdkProvider = (signal?: AbortSignal) =>
    createVanaStorageProvider({
      endpoint: params.config.storage.config.vana?.apiUrl,
      chainId,
      ownerAddress: owner,
      signer: {
        address: params.serverAccount.address,
        signMessage: (message: string) =>
          params.serverAccount.signMessage(message),
      },
      // Always set: a 429 or 503 must reach the send governor, not the SDK's
      // own retry loop (see `throttleAwareFetch`).
      fetchImpl: throttleAwareFetch((input, init) =>
        feed.fetch(input, { ...init, ...(signal ? { signal } : {}) }),
      ),
    });
  const adapter =
    params.audience && params.audience !== endpoint
      ? createAudienceVanaAdapter({
          endpoint,
          audience: params.audience,
          chainId,
          owner,
          signer: params.serverAccount,
          feed,
        })
      : createSdkStorageAdapter(sdkProvider(), {
          // The provider's transport is its `fetchImpl`; a provider built
          // per signal sends every request of one call under that signal.
          providerFor: (signal) => sdkProvider(signal),
          // Mirror the provider's keying: PUT/GET target
          // `${endpoint}/v1/chains/${chainId}/blobs/${owner}/${encodeURIComponent-per-segment(key)}`.
          // The download worker hands us `{scope}/{version}` and we rebuild the
          // exact URL the provider's pathFromUrl() validator accepts.
          urlForKey: (key) => {
            const subpath = key
              .split("/")
              .map((segment) => encodeURIComponent(segment))
              .join("/");
            return `${endpoint}/v1/chains/${chainId}/blobs/${owner}/${subpath}`;
          },
        });
  return {
    ...adapter,
    exists,
    downloadBounded,
    onRateLimitPolicy: feed.subscribe,
  };
}

/** Hosted entry. No SDK provider, signer or write transport. */
export function createVanaReadOnlyStorageAdapter(params: {
  config: ServerConfig;
  serverOwner: `0x${string}`;
  readOnly: NonNullable<StorageReadSigning["readOnly"]>;
  fetch?: typeof fetch;
  logger?: Pick<Logger, "warn">;
}): BoundedStorageAdapter {
  const endpoint = resolveVanaStorageEndpoint(params.config);
  const owner = params.serverOwner.toLowerCase() as `0x${string}`;
  const chainId = params.config.gateway.chainId;
  const prefix = `${endpoint}/v1/chains/${chainId}/blobs/${owner}/`;
  const feed = createRateLimitPolicyFeed(params.fetch);
  const claim = readClaims({
    authorize: params.readOnly.authorizeRead,
    failClosed: params.readOnly.onSigningFailure === "refuse",
    ...(params.logger ? { logger: params.logger } : {}),
  });
  return {
    ...createReadOnlyAdapter({ endpoint, chainId, owner, feed, claim }),
    downloadBounded: boundedBlobDownload(prefix, feed.fetch, claim),
    onRateLimitPolicy: feed.subscribe,
  };
}

/**
 * Existence by an HTTP HEAD on the blob URL: the body is never read. The probe
 * carries its own HEAD claim when the adapter has a read signer (a GET claim
 * does not cover a HEAD); see `readClaims` for when it goes unsigned.
 * Only a 200 answers "present" and only a 404 "absent"; every other status
 * (204, 202, 401, redirects included) throws, so the caller's
 * retry policy applies and a refusal is never read as a missing blob.
 */
function headProbe(
  prefix: string,
  fetchFn: typeof fetch,
  claim: ReadClaim,
): StorageAdapter["exists"] {
  return async (url, signal) => {
    const parsed = new URL(url);
    if (
      !parsed.href.startsWith(prefix) ||
      ENCODED_PATH_SEPARATOR_PATTERN.test(parsed.pathname)
    )
      throw new Error("Blob URL does not match configured namespace");
    const authorization = await claim({
      method: "HEAD",
      url: parsed.href,
      ...(signal ? { signal } : {}),
    });
    const response = await fetchFn(parsed.href, {
      method: "HEAD",
      ...(authorization ? { headers: { authorization } } : {}),
      cache: "no-store",
      redirect: "error",
      ...(signal ? { signal } : {}),
    });
    await response.body?.cancel();
    if (response.status === 200) return true;
    if (response.status === 404) return false;
    if (response.status === 429 || response.status === 503) {
      throw Object.assign(new Error(`Blob probe failed (${response.status})`), {
        status: response.status,
        retryAfterMs: parseRetryAfterHeader(
          response.headers.get("retry-after"),
          Date.now(),
        ),
      });
    }
    throw Object.assign(new Error(`Blob probe failed (${response.status})`), {
      status: response.status,
    });
  };
}

/**
 * A GET of the canonical URL (signed when the adapter has a read signer),
 * outside the SDK so the read never enters SDK blob buffering: it stops on
 * `Content-Length` or cancels the stream at the budget.
 */
function boundedBlobDownload(
  prefix: string,
  fetchFn: typeof fetch,
  claim: ReadClaim,
): BoundedStorageAdapter["downloadBounded"] {
  return async (url, budget) => {
    const parsed = new URL(url);
    if (
      !parsed.href.startsWith(prefix) ||
      ENCODED_PATH_SEPARATOR_PATTERN.test(parsed.pathname)
    )
      throw new Error("Blob URL does not match configured namespace");
    budget.charge();
    const authorization = await claim({
      method: GET_METHOD,
      url: parsed.href,
      ...(budget.signal ? { signal: budget.signal } : {}),
    });
    const response = await fetchFn(parsed.href, {
      ...(authorization ? { headers: { authorization } } : {}),
      signal: budget.signal,
      cache: "no-store",
      redirect: "error",
    });
    if (!response.ok) {
      const retryAfterMs = await settleFailure(response);
      throw Object.assign(
        new Error(`Blob download failed (${response.status})`),
        {
          status: response.status,
          ...(retryAfterMs === undefined ? {} : { retryAfterMs }),
        },
      );
    }
    return readBoundedResponse(response, budget);
  };
}

/** Reads signed by the host's authorizer; uploads and deletes are refused. */
function createReadOnlyAdapter(options: {
  endpoint: string;
  chainId: number;
  owner: `0x${string}`;
  feed: RateLimitPolicyFeed;
  claim: ReadClaim;
}): StorageAdapter {
  const blobPrefix = `${options.endpoint}/v1/chains/${options.chainId}/blobs/${options.owner}/`;

  function invalidBlobUrl(): StorageError {
    return new StorageError(
      "Blob URL does not match the configured storage namespace",
      DOWNLOAD_FAILED,
      VANA_STORAGE,
    );
  }

  return {
    async download(storageUrl, signal) {
      signal?.throwIfAborted();
      let requestUrl: string;
      try {
        const parsed = new URL(storageUrl);
        if (ENCODED_PATH_SEPARATOR_PATTERN.test(parsed.pathname)) {
          throw invalidBlobUrl();
        }
        requestUrl = parsed.href;
      } catch {
        throw invalidBlobUrl();
      }
      if (!requestUrl.startsWith(blobPrefix)) {
        throw invalidBlobUrl();
      }

      const authorization = await options.claim({
        method: GET_METHOD,
        url: requestUrl,
        ...(signal ? { signal } : {}),
      });
      let response: Response;
      try {
        // A claim never follows a redirect, nor does another origin's answer
        // pass for this blob.
        response = await options.feed.fetch(requestUrl, {
          method: GET_METHOD,
          ...(authorization ? { headers: { authorization } } : {}),
          redirect: "error",
          ...(signal ? { signal } : {}),
        });
      } catch (cause) {
        throw new StorageError(
          "vana-storage download network error",
          DOWNLOAD_ERROR,
          VANA_STORAGE,
          { cause: cause instanceof Error ? cause : undefined },
        );
      }
      if (response.status === 429 || response.status === 503) {
        throw await throttleError(response);
      }
      if (!response.ok) {
        throw new StorageError(
          `vana-storage download failed: ${response.status} ${response.statusText}`,
          DOWNLOAD_FAILED,
          VANA_STORAGE,
        );
      }

      const blob = await response.blob();
      return new Uint8Array(await blob.arrayBuffer());
    },
    async upload(_key, _data, signal) {
      signal?.throwIfAborted();
      throw new ServerSigningUnavailableError();
    },
    async delete() {
      throw new ServerSigningUnavailableError();
    },
    exists: headProbe(blobPrefix, options.feed.fetch, options.claim),
    urlForKey(key) {
      const subpath = key
        .split("/")
        .map((segment) => encodeURIComponent(segment))
        .join("/");
      return `${blobPrefix}${subpath}`;
    },
  };
}
