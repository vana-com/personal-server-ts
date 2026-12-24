import type { OwnedAccountStorageMode } from "@opendatalabs/personal-server-ts-core/api";
/**
 * Sync routes — endpoints for triggering and monitoring the sync engine.
 * All endpoints require owner authentication.
 */

import type {
  CycleReport,
  LocalSync,
  ViewChanges,
} from "@opendatalabs/personal-server-ts-core/localdb";
import { Hono } from "hono";
import { streamSSE } from "hono/streaming";
import { ProtocolError } from "@opendatalabs/personal-server-ts-core/errors";
import type { Logger } from "pino";
import type { SyncManager } from "@opendatalabs/personal-server-ts-core/sync";
import {
  handlePersonalServerSyncRequest,
  type PersonalServerApiDispatchOptions,
} from "@opendatalabs/personal-server-ts-core/api";
import type { TokenStore } from "../token-store.js";
import { createServerApiAuth } from "../api-auth.js";
import { createFeedWriter } from "./sync-event-writer.js";
import type { GatewayClient } from "@opendatalabs/vana-sdk/node";

export interface SyncRouteDeps {
  logger: Logger;
  serverOrigin: string | (() => string);
  serverOwner?: `0x${string}`;
  gateway: GatewayClient;
  devToken?: string;
  accessToken?: string;
  tokenStore?: TokenStore;
  syncManager: SyncManager | null; // null when sync disabled
  localSync?: LocalSync | (() => Promise<LocalSync>);
  accountStorageMode?: OwnedAccountStorageMode;
  /**
   * An always-on server: its host polls the status until the server can answer
   * a read. A mode refusal is such an answer, so the status reports it as
   * `blocked` instead of failing.
   */
  hosted?: boolean;
  /** The recorder the database was opened with; absent when there is none. */
  viewChanges?: ViewChanges;
  /** Resolve a file selector without reading its body until its connection synced. */
  localFile?: (
    id: string,
  ) => Promise<{ connectionId: string; read: () => Promise<Response> } | null>;
  mountPath?: PersonalServerApiDispatchOptions["basePath"];
  /** The server loads a switched account's data when a request needs it. */
  loadsOnDemand?: boolean;
}

export function syncRoutes(deps: SyncRouteDeps): Hono {
  const app = new Hono();

  const auth = createServerApiAuth({
    serverOrigin: deps.serverOrigin,
    serverOwner: deps.serverOwner,
    gateway: deps.gateway,
    devToken: deps.devToken,
    accessToken: deps.accessToken,
    tokenStore: deps.tokenStore,
  });

  const local = async () => {
    const mode = deps.accountStorageMode?.read();
    if (mode === "unknown")
      throw new ProtocolError(
        503,
        "ACCOUNT_MODE_UNKNOWN",
        "Waiting for the account storage mode",
      );
    if (!deps.localSync)
      throw new ProtocolError(
        503,
        "STREAM_READ_UNAVAILABLE",
        "Stream sync is unavailable",
      );
    return typeof deps.localSync === "function"
      ? deps.localSync()
      : deps.localSync;
  };
  const legacy = () =>
    deps.accountStorageMode
      ? deps.accountStorageMode.read() === "unswitched"
      : !deps.localSync;
  // The stream routes serve a switched account only. The mode can move across
  // any await, so each route asks again after its awaits.
  const requireStreamMode = () => {
    if (
      deps.accountStorageMode &&
      deps.accountStorageMode.read() !== "switched"
    )
      throw new ProtocolError(
        503,
        "ACCOUNT_MODE_UNKNOWN",
        "The account storage mode is not switched",
      );
  };
  const isStreamMode = () =>
    !deps.accountStorageMode || deps.accountStorageMode.read() === "switched";
  // Once the Response is returned the handler cannot stop its body, so the
  // body is wrapped: every pull re-checks the mode, and on mode loss the
  // unread remainder is cancelled instead of streaming to completion.
  // Unchanged-mode reads pass one chunk per pull, so backpressure is
  // preserved; a null body is returned untouched.
  const guardFileStream = (response: Response): Response => {
    if (!response.body) return response;
    const source = response.body.getReader();
    // Do not pull ahead of downstream demand.
    const guarded = new ReadableStream<Uint8Array>(
      {
        async pull(controller) {
          if (!isStreamMode()) {
            await source.cancel().catch(() => undefined);
            controller.error(
              new ProtocolError(
                503,
                "ACCOUNT_MODE_UNKNOWN",
                "The account storage mode is not switched",
              ),
            );
            return;
          }
          const { value, done } = await source.read();
          if (done) {
            controller.close();
            return;
          }
          if (!isStreamMode()) {
            await source.cancel().catch(() => undefined);
            controller.error(
              new ProtocolError(
                503,
                "ACCOUNT_MODE_UNKNOWN",
                "The account storage mode is not switched",
              ),
            );
            return;
          }
          if (value) controller.enqueue(value);
        },
        async cancel() {
          await source.cancel().catch(() => undefined);
        },
      },
      { highWaterMark: 0 },
    );
    return new Response(guarded, {
      status: response.status,
      statusText: response.statusText,
      headers: response.headers,
    });
  };
  app.post("/trigger", async (c, next) => {
    if (legacy()) return next();
    await auth.authorizeOwner(c.req.raw);
    requireStreamMode();
    // A signal, not a sync request: through the manager, which coalesces it
    // with the cycle that is running and cycles only if the registry moved.
    if (c.req.query("when") === "changed" && deps.syncManager) {
      void deps.syncManager.requestPull().catch(() => undefined);
      return c.json({ status: "started", message: "Sync triggered" }, 202);
    }
    const sync = await local();
    requireStreamMode();
    // A cycle publishes. With cloud sync off the owner's data stays here, so a
    // trigger only makes what is stored readable.
    // The cycle reports a source that failed and does not throw, so the answer
    // names those sources: without them a client reads the 202 as "all is up".
    let failedSources: CycleReport["failedUploads"];
    if (sync.localOnly) await sync.commitLocally();
    else failedSources = (await sync.cycle())?.failedUploads;
    // Not every source with data left has failed: a pass can wait, or go on in
    // the next cycle. Only this list says that a source missing from it is done,
    // so it is left out when it cannot be read, never sent as empty.
    const pendingSources = await sync.pendingSources().catch((err: unknown) => {
      deps.logger.warn({ err }, "sync trigger: could not read what is left");
      return undefined;
    });
    requireStreamMode();
    return c.json(
      {
        status: "started",
        message: "Sync triggered",
        ...(failedSources?.length ? { failedSources } : {}),
        ...(pendingSources ? { pendingSources } : {}),
      },
      202,
    );
  });
  const reportsRefusal = () =>
    deps.hosted === true &&
    (!(deps.localSync || deps.loadsOnDemand) ||
      deps.accountStorageMode?.read() === "unknown");
  app.get("/status", async (c, next) => {
    if (legacy() || reportsRefusal()) return next();
    await auth.authorizeOwner(c.req.raw);
    requireStreamMode();
    // Nothing is synced ahead, and each read says what it cannot load.
    if (deps.loadsOnDemand)
      return c.json({
        syncing: false,
        lastSync: new Date().toISOString(),
        pendingFiles: 0,
        hydratedScopes: [],
        errors: [],
        blocked: null,
      });
    const sync = await local();
    requireStreamMode();
    const status = await sync.listing.status();
    requireStreamMode();
    // The probe period is how a client learns this server answers
    // `?when=changed` with a pull and not a full cycle.
    return c.json({
      ...status,
      changeProbeMs: deps.syncManager?.getStatus().changeProbeMs ?? 0,
    });
  });
  // The owner's change feed, so a screen follows the local store instead of
  // polling it. Standard server-sent events:
  //   `ready`  {}                  the feed is live; read now to catch up
  //   `view`   {connectionIds}     what a reader sees of these connections moved
  //   `status` <SyncStatus>        the sync manager's status changed
  // No event carries record data. Both sources are subscribed before `ready`
  // is sent, so a change after `ready` is never missed; a client reads once
  // after every `ready` to cover the change before it. The manager's current
  // status follows `ready`, so a client that listens only for status learns
  // what it missed while it was away without a read.
  app.get("/events", async (c) => {
    await auth.authorizeOwner(c.req.raw);
    // Same rule as `requireStreamMode`: a host with no mode source serves the
    // feed; one with a source serves it only while switched.
    requireStreamMode();
    const openingMode = deps.accountStorageMode?.read();
    return streamSSE(c, async (stream) => {
      let endFeed!: () => void;
      const left = new Promise<void>((resolve) => {
        endFeed = resolve;
      });
      stream.onAbort(endFeed);
      // One writer per connection folds what arrives while a frame is being
      // written, so a reader that stops reading holds bounded memory.
      // Validate at dequeue, not at enqueue: a slow reader may still have
      // frames pending when the account leaves switched mode.
      const feed = createFeedWriter(async (event, data): Promise<void> => {
        if (deps.accountStorageMode?.read() !== openingMode) {
          feed.close();
          endFeed();
          return;
        }
        await stream.writeSSE({ event, data: JSON.stringify(data) });
      });
      // A subscription joins this list when it is acquired, so whatever
      // happens next releases exactly what was acquired.
      const release: Array<() => void> = [];
      try {
        if (deps.viewChanges)
          release.push(
            deps.viewChanges.subscribe(({ connectionIds }) =>
              feed.views(connectionIds),
            ),
          );
        if (deps.syncManager) {
          release.push(
            deps.syncManager.subscribeStatus((status) => feed.status(status)),
          );
        }
        feed.ready();
        if (deps.syncManager) feed.status(deps.syncManager.getStatus());
        await left;
      } catch (err) {
        deps.logger.warn({ err }, "sync event feed failed; closing it");
      } finally {
        feed.close();
        for (const stop of release.reverse()) {
          try {
            stop();
          } catch (err) {
            try {
              deps.logger.warn({ err }, "sync event feed release failed");
            } catch {
              // A broken logger must not prevent the remaining releases.
            }
          }
        }
      }
    });
  });
  app.post("/file/:id", async (c, next) => {
    if (legacy()) return next();
    await auth.authorizeOwner(c.req.raw);
    requireStreamMode();
    const file = await deps.localFile?.(c.req.param("id"));
    requireStreamMode();
    if (!file)
      return c.json({ error: { errorCode: "STREAM_DATA_NOT_FOUND" } }, 404);
    const sync = await local();
    requireStreamMode();
    // Syncing the connection publishes it, which cloud sync off rules out.
    const result = sync.localOnly
      ? undefined
      : await sync.syncConnection(file.connectionId);
    requireStreamMode();
    if (result?.error)
      return c.json(
        {
          error: {
            errorCode: "STREAM_READ_UNAVAILABLE",
            message:
              result.status === "update_required"
                ? "An update is required to sync this connection"
                : "Could not sync the file's connection",
            connectionId: result.connectionId,
            ...(result.failedStreams
              ? { failedStreams: result.failedStreams }
              : {}),
          },
        },
        503,
      );
    const response = await file.read();
    try {
      requireStreamMode();
    } catch (error) {
      void response.body?.cancel().catch(() => undefined);
      throw error;
    }
    return guardFileStream(response);
  });

  app.all("*", (c) =>
    handlePersonalServerSyncRequest(
      c.req.raw,
      {
        auth,
        syncManager: deps.syncManager,
        logger: deps.logger,
      },
      { basePath: deps.mountPath },
    ),
  );

  return app;
}
