import type { ServerConfig } from "../../schemas/server-config.js";
import type { ServerAccount } from "../../keys/server-account.js";
import type {
  BoundedStorageAdapter,
  StorageCredentialProvider,
} from "./interface.js";
import { createGoogleDriveStorageAdapter } from "./gdrive.js";
import {
  createVanaSyncStorageAdapter,
  type StorageReadSigning,
} from "./vana.js";
import type { Logger } from "../../logger/index.js";
import { isDefinitiveNotFound } from "./sdk.js";

/** `StorageReadSigning` (required) says how the Vana adapter signs reads. */
export type CreateSyncStorageAdapterParams = StorageReadSigning & {
  config: ServerConfig;
  serverOwner: `0x${string}`;
  serverAccount: Pick<ServerAccount, "address" | "signMessage">;
  /** Where a read signing failure is reported; see `createVanaSyncStorageAdapter`. */
  logger?: Pick<Logger, "warn">;
  audience?: string;
  fetch?: typeof fetch;
  /** Host-owned short-lived access-token broker for OAuth storage backends. */
  storageCredentials?: StorageCredentialProvider;
  /**
   * When true and backend is an external provider (e.g. `gdrive`), a definitive
   * 404 on download falls back to reading from Vana Hosted Storage so data
   * uploaded before switching backends remains readable without 404 quarantine.
   */
  fallbackReadToVana?: boolean;
};

/**
 * Single storage adapter factory for PS Node and PS Lite.
 * Selects the adapter from `config.storage.backend` without hardcoding Vana
 * Hosted Storage across call sites.
 */
export function createSyncStorageAdapter(
  params: CreateSyncStorageAdapterParams,
): BoundedStorageAdapter {
  const backend = params.config.storage.backend;

  // Every `StorageBackend` value is mapped here. Only `gdrive` has its own
  // adapter; the others use the hosted (Vana) adapter, as before this switch
  // was explicit. A new schema value fails typecheck until it is mapped.
  switch (backend) {
    case "local":
    case "vana":
    case "ipfs":
    case "dropbox":
      return createVanaSyncStorageAdapter({
        config: params.config,
        serverOwner: params.serverOwner,
        serverAccount: params.serverAccount,
        ...storageReadSigning(params),
        logger: params.logger,
        audience: params.audience,
        fetch: params.fetch,
      });
    case "gdrive": {
      const gdriveConfig = params.config.storage.config.gdrive;
      if (!gdriveConfig?.folderId) {
        throw new Error(
          "Google Drive storage backend requires storage.config.gdrive.folderId",
        );
      }
      if (!params.storageCredentials) {
        throw new Error(
          "Google Drive storage backend requires a host storageCredentials provider",
        );
      }
      const chainId = params.config.gateway.chainId;
      const primary = createGoogleDriveStorageAdapter({
        folderId: gdriveConfig.folderId,
        credentials: params.storageCredentials,
        chainId,
        apiBaseUrl: gdriveConfig.apiBaseUrl,
        fetch: params.fetch,
      });
      if (!params.fallbackReadToVana) {
        return primary;
      }
      const vanaFallback = createVanaSyncStorageAdapter({
        config: params.config,
        serverOwner: params.serverOwner,
        serverAccount: params.serverAccount,
        ...storageReadSigning(params),
        logger: params.logger,
        audience: params.audience,
        fetch: params.fetch,
      });
      return withVanaReadFallback(
        primary,
        vanaFallback,
        `gdrive://${gdriveConfig.folderId}/chains/${chainId}/`,
      );
    }
    default: {
      const unmapped: never = backend;
      throw new Error(`Unknown storage backend "${String(unmapped)}"`);
    }
  }
}

/** The read-signing fields of `params`, to pass on to the Vana adapter. */
function storageReadSigning(params: StorageReadSigning): StorageReadSigning {
  return params.readOnly
    ? { readOnly: params.readOnly }
    : { serverAccountKind: params.serverAccountKind };
}

function withVanaReadFallback(
  primary: BoundedStorageAdapter,
  fallback: BoundedStorageAdapter,
  primaryPrefix: string,
): BoundedStorageAdapter {
  const keyFromPrimaryUrl = (url: string): string | null => {
    if (!url.startsWith(primaryPrefix)) return null;
    const rest = url.slice(primaryPrefix.length);
    if (!rest) return null;
    return rest
      .split("/")
      .map((segment) => decodeURIComponent(segment))
      .join("/");
  };

  return {
    ...primary,
    async download(url, signal) {
      try {
        return await primary.download(url, signal);
      } catch (err) {
        if (!isDefinitiveNotFound(err)) throw err;
        const key = keyFromPrimaryUrl(url);
        if (!key) throw err;
        return fallback.download(fallback.urlForKey(key), signal);
      }
    },
    async downloadBounded(url, budget) {
      try {
        return await primary.downloadBounded(url, budget);
      } catch (err) {
        if (!isDefinitiveNotFound(err)) throw err;
        const key = keyFromPrimaryUrl(url);
        if (!key) throw err;
        return fallback.downloadBounded(fallback.urlForKey(key), budget);
      }
    },
    async delete(url) {
      // Delete from both primary (Google Drive) and fallback (Vana Hosted
      // Storage) so pre-switch hosted blobs are never left behind when a user
      // deletes a scope after migrating to Google Drive. Any non-404 error from
      // either backend propagates so the delete worker retains its pending
      // deletion marker and retries.
      const primaryDeleted = await primary.delete(url);
      const key = keyFromPrimaryUrl(url);
      if (!key) {
        return primaryDeleted;
      }
      const fallbackDeleted = await fallback.delete(fallback.urlForKey(key));
      return primaryDeleted || fallbackDeleted;
    },
  };
}
