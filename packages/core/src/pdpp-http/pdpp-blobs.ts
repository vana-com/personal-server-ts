import type { PdppTokenContext } from "../ports/pdpp-auth.js";
import type { ReplicaReader } from "../replication/visibility-policy.js";
import { Hono, type Context } from "hono";
import { PdppError } from "../errors/pdpp-catalog.js";
import { PDPP_VERSION } from "../pdpp-version.js";
import { selectByteRange } from "./byte-range.js";
import {
  pdppVersionFailure,
  pdppVersionMiddleware,
  versionedHeaders,
} from "./pdpp-version-negotiation.js";
import type { PdppAuthorizationService } from "../ports/pdpp-auth.js";
import {
  PdppAuthorizationUnavailableError,
  pdppClientReadBinding,
  storedInstanceFor,
} from "../ports/pdpp-auth.js";
import type {
  PdppChainEnforcementPort,
  PdppPublicOrigin,
} from "./pdpp-records.js";
import { isThisServersOwner, resourceMetadataUrlFor } from "./pdpp-records.js";
import { parseRecordQuery } from "../api/pdpp-record-query.js";
import {
  recordKeyWithinGrantResources,
  recordWithinGrantTimeConstraint,
  resolveReadScope,
  mapInactiveToError,
  type PdppRecordStore,
  type PdppReplicaReadStore,
  type StreamDeclarationRegistry,
} from "../storage/pdpp-records/portable.js";

export type BlobReadStore = Pick<
  PdppReplicaReadStore,
  | "getBlobMeta"
  | "findBlobReferences"
  | "getRecord"
  | "getBlobBytes"
  | "getBlobRange"
> & {
  validate?: () => Promise<boolean>;
  withReadSnapshot?<T>(read: () => T): T;
  /**
   * What the bytes of this reader really come from, when the reader object is
   * rebuilt for each request. The route remembers which files it has verified
   * per identity, so two readers over different storage never share a mark.
   * Absent: the reader object itself is the identity.
   */
  windowIdentity?: object;
};
export interface PdppBlobsRouteDeps {
  /** Same per-grant read admission as the record routes. */
  readRateLimit?: (grantId: string) => number | null;
  /** The canonical store. Bytes are always loaded through the reader port. */
  store: PdppRecordStore;
  /**
   * Reader capability that authorizes every blob read. The app host
   * (`createApp`) always supplies it. Absent only when the route runs without
   * a host, in tests: then every token class reads `store`.
   */
  reads?: (reader: ReplicaReader) => BlobReadStore;
  prepareReads?: (
    context: PdppTokenContext,
    blobId: string,
  ) => Promise<BlobReadStore>;
  auth: PdppAuthorizationService;
  declarations: StreamDeclarationRegistry;
  instancesForSubject?: (subjectId: string) => string[];
  /** Active registered connections: what a grant's source check reads. */
  instancesForSource?: (subjectId: string, sourceId: string) => string[];
  /**
   * What an owner token may read for a source, held connections included.
   * Owner reads use it where grant reads use `instancesForSource`.
   */
  readableInstancesForSource?: (
    subjectId: string,
    sourceId: string,
  ) => string[];
  /** This server's owner; only its owner tokens re-read held sources. */
  ownerSubjectId?: string;
  /** See `PdppRecordsRouteDeps.refreshHeldSources`. */
  refreshHeldSources?: () => Promise<void>;
  isConnectionAvailable?: (instance: string) => boolean;
  /**
   * Loads raw blob bytes for a blob_id, or undefined if not locally stored.
   * Optional: when absent or throwing, GET fails closed with `api_error` (500) instead of a fabricated 200.
   */
  readBlobBytes?: (
    blobId: string,
  ) => Promise<Uint8Array<ArrayBuffer> | undefined>;
  /**
   * Design 2 (Vana-6.1): the same chain gate the record routes apply. A
   * client blob read needs its grant's chain entry live, exactly like a
   * record read; owner reads are not gated.
   */
  chainEnforcement?: PdppChainEnforcementPort;
  /** See `PdppRecordsRouteDeps.publicOrigin`. */
  publicOrigin?: PdppPublicOrigin;
}

function requestId(): string {
  return `req_${globalThis.crypto.randomUUID()}`;
}

/** A §4 `blob_ref` value naming `blobId`. */
function isBlobRefTo(value: unknown, blobId: string): boolean {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    (value as { blob_id?: unknown }).blob_id === blobId
  );
}

function jsonErrorFor(
  publicOrigin: PdppPublicOrigin | undefined,
  c: Context,
  err: PdppError,
  reqId: string,
  extraHeaders?: Record<string, string>,
) {
  // Every 401 carries the challenge, not just the missing-token branch: a
  // client holding a STALE token is exactly who needs the pointer back to the
  // metadata document in order to re-authorize.
  const headers: Record<string, string> = versionedHeaders(
    c,
    {
      "Request-Id": reqId,
      ...(err.status === 401 && {
        "WWW-Authenticate": `Bearer error="invalid_token", resource_metadata="${resourceMetadataUrlFor(c, publicOrigin)}"`,
      }),
      ...extraHeaders,
    },
    PDPP_VERSION,
  );
  if (err instanceof PdppAuthorizationUnavailableError) {
    headers["Retry-After"] = String(err.retryAfterSeconds);
  }
  return c.json(err.toJSON(reqId), err.status as never, headers);
}

/**
 * How many verified files one route instance remembers. The oldest is
 * forgotten first; a forgotten file is just read whole again on its next
 * ranged request.
 */
const VERIFIED_BLOBS_MAX = 4096;

export function pdppBlobsRoutes(deps: PdppBlobsRouteDeps): Hono {
  const app = new Hono();
  /**
   * Files this process has read whole and seen verify (size and SHA-256, done
   * inside getBlobBytes). The mark is keyed by the storage the bytes came from
   * (its window identity), the blob id, the SHA-256 and the size in the
   * metadata of the request that verified it. A file whose metadata later
   * names another digest or size, or that another store holds, has another key
   * and is read whole and verified again. A window is also refused unless the
   * id is `sha256:` plus the metadata digest. A ranged read of a marked file
   * reads only its window, after the store's O(1) size check, and does not
   * hash again. Remaining limit: bytes that rot at rest with no metadata
   * change after the whole read are not caught by a ranged read until the next
   * whole read of that file (a GET without Range) or a restart. A whole read
   * that fails verification drops the mark.
   */
  const verifiedBlobs = new Set<string>();
  const identities = new WeakMap<object, number>();
  let nextIdentity = 0;
  const verifiedKey = (
    reads: { windowIdentity?: object },
    blobId: string,
    meta: { sha256: string; sizeBytes: number },
  ): string | undefined => {
    if (blobId !== `sha256:${meta.sha256}`) return undefined;
    const identity = reads.windowIdentity ?? reads;
    let n = identities.get(identity);
    if (n === undefined) identities.set(identity, (n = nextIdentity++));
    return `${n}|${blobId}|${meta.sizeBytes}`;
  };
  const markVerified = (key: string | undefined) => {
    if (!key) return;
    verifiedBlobs.delete(key);
    verifiedBlobs.add(key);
    if (verifiedBlobs.size > VERIFIED_BLOBS_MAX)
      verifiedBlobs.delete(verifiedBlobs.values().next().value as string);
  };
  const jsonError = (
    c: Context,
    err: PdppError,
    reqId: string,
    extraHeaders?: Record<string, string>,
  ) => jsonErrorFor(deps.publicOrigin, c, err, reqId, extraHeaders);
  // Every failure on this route answers the unified §8 error body; a fault
  // is `api_error`, never the legacy handler's shape (RS item 6).
  app.onError((error, c) =>
    jsonError(
      c,
      error instanceof PdppError
        ? error
        : new PdppError("api_error", "Internal server error"),
      requestId(),
    ),
  );
  // The blob endpoint is a Core RS operation, so it negotiates PDPP-Version
  // like every other one (spec-core §8; RS item 11).
  app.use(
    "*",
    // Every path of this router is the Core blob operation.
    pdppVersionMiddleware(requestId),
  );
  const readsFor = deps.reads ?? (() => deps.store);

  /**
   * Authorizes a blob fetch through the same path a record read uses (spec §8): finds every
   * record referencing this blob_id, then grants access if ANY one passes instance scope,
   * resources, time_constraint, and has blob_ref in its record's specific granted field
   * projection. Identical bytes can be referenced by more than one record, so an inaccessible
   * reference must not hide an accessible one.
   */
  async function authorizeBlobAccess(
    c: Context,
    blobId: string,
  ): Promise<
    | { error: Response }
    | {
        ok: true;
        store: BlobReadStore;
        meta: NonNullable<ReturnType<BlobReadStore["getBlobMeta"]>>;
        /** Spends one read; a Response when the budget is spent. */
        chargeReadBudget(): Response | undefined;
        runIfReadable(read: () => void): Promise<boolean>;
        readBytes(): Uint8Array | undefined | Promise<Uint8Array | undefined>;
        /**
         * A window of the bytes, behind the same authorization as readBytes
         * and not re-hashed. Absent when the reader has no window source.
         */
        readRange?: (
          start: number,
          endInclusive: number,
        ) => Uint8Array | undefined;
      }
  > {
    const reqId = requestId();
    const header = c.req.header("Authorization");
    const token = header?.match(/^Bearer\s+(.+)$/i)?.[1];
    if (!token) {
      const err = new PdppError(
        "authentication_error",
        "Missing or invalid access token",
      );
      return {
        error: jsonError(c, err, reqId, {
          // Absolute, on the public origin (RFC 9728 §5.1) -- shares the
          // records route's helper so the two cannot drift.
          "WWW-Authenticate": `Bearer error="invalid_token", resource_metadata="${resourceMetadataUrlFor(c, deps.publicOrigin)}"`,
        }),
      };
    }
    let context;
    try {
      context = await deps.auth.resolveToken(token);
    } catch (error) {
      if (!(error instanceof PdppAuthorizationUnavailableError)) throw error;
      return { error: jsonError(c, error, reqId) };
    }
    if (!context.active) {
      const err = mapInactiveToError(context);
      return { error: jsonError(c, err, reqId) };
    }
    // Version is reported only once the token is active (spec-core §8).
    const versionFailure = pdppVersionFailure(c);
    if (versionFailure) return { error: jsonError(c, versionFailure, reqId) };

    // spec-core §8 "Get a blob": unknown parameters are a 400 (RS item 10),
    // and `instance_id` is REQUIRED on every blob request: "The resource
    // server MUST reject a blob request without it with 400
    // `invalid_request`" (RS items 18, 23).
    let instanceId: string;
    try {
      const query = parseRecordQuery(c.req.url, "getBlob");
      if (query.instanceId === undefined) {
        throw new PdppError(
          "invalid_request",
          "instance_id is required on every blob request",
          { param: "instance_id" },
        );
      }
      // AS item 29: a client names its pairwise handle.
      instanceId = storedInstanceFor(context, query.instanceId);
    } catch (error) {
      if (!(error instanceof PdppError)) throw error;
      return { error: jsonError(c, error, reqId) };
    }

    // Design 2: the chain gate, before any blob metadata is looked at, so a
    // client whose chain entry is gone learns nothing about the blob.
    const verifyChain = async () => {
      const grantId = context.grant?.grant_id;
      return grantId && deps.chainEnforcement
        ? deps.chainEnforcement.authorize({
            clientId: context.clientId ?? "",
            pdppGrantId: grantId,
          })
        : ({
            ok: false,
            retryable: false,
            reason: "No chain binding for this grant",
          } as const);
    };
    if (deps.chainEnforcement && context.tokenKind === "client") {
      const decision = await verifyChain();
      if (!decision.ok) {
        if (decision.retryable)
          return {
            error: jsonError(
              c,
              new PdppError(
                "api_error",
                "Chain authorization could not be verified",
              ),
              reqId,
              { "Retry-After": "5" },
            ),
          };
        return {
          error: jsonError(
            c,
            new PdppError("grant_revoked", decision.reason),
            reqId,
          ),
        };
      }
    }

    // DELETE removes the grant's record references and claim rows. Check its
    // connection before blob metadata so callers still get the K7 refusal.
    if (context.tokenKind !== "owner") {
      const grantInstances = (context.grant?.streams ?? []).flatMap(
        (stream) => stream.instance_ids,
      );
      if (
        grantInstances.some(
          (instance) => deps.isConnectionAvailable?.(instance) === false,
        )
      ) {
        // Core 2014: a client handle naming no stored instance is 403
        // grant_invalid.
        const err = new PdppError(
          "grant_invalid",
          "The connection for this grant is unavailable",
        );
        return { error: jsonError(c, err, reqId) };
      }
    }

    if (isThisServersOwner(context, deps.ownerSubjectId))
      await deps.refreshHeldSources?.();

    const store: BlobReadStore = deps.prepareReads
      ? await deps.prepareReads(context, blobId)
      : readsFor(context.tokenKind === "owner" ? "owner" : "grant");
    const authorizedMeta = () => {
      const meta = store.getBlobMeta(blobId);
      if (!meta) return undefined;
      // A blob_id is unique only within one instance: only references in
      // the selected instance count (spec-core §8 "Get a blob").
      const references = store
        .findBlobReferences(blobId)
        .filter((reference) => reference.instance === instanceId);
      if (context.tokenKind === "owner") {
        if (!context.subjectId) return undefined;
        const currentInstances = deps.instancesForSubject?.(context.subjectId);
        const sourceInstances = context.sourceId
          ? ((deps.readableInstancesForSource ?? deps.instancesForSource)?.(
              context.subjectId,
              context.sourceId,
            ) ?? [])
          : (currentInstances ?? []);
        const ownedInstances = context.instanceIds
          ? context.instanceIds.filter((instance) =>
              sourceInstances.includes(instance),
            )
          : context.sourceId
            ? sourceInstances
            : [];
        return references.some((reference) =>
          ownedInstances.includes(reference.instance),
        )
          ? meta
          : undefined;
      }

      for (const reference of references) {
        const declaration = deps.declarations.forInstance(
          reference.instance,
          reference.stream,
        );
        let scope;
        try {
          scope = resolveReadScope(context, reference.stream, declaration);
        } catch {
          continue;
        }
        if (!scope.instanceIds.includes(reference.instance)) continue;
        if (
          !recordKeyWithinGrantResources(reference.recordKey, scope.streamGrant)
        )
          continue;
        const record = store.getRecord(
          reference.instance,
          reference.stream,
          reference.recordKey,
        );
        if (
          !record ||
          record.deleted ||
          !recordWithinGrantTimeConstraint(record.data, scope.streamGrant)
        )
          continue;
        // spec-core §8 "Get a blob" check 3: the field that holds the
        // reference is in the grant's authorized projection. The field is
        // found by its blob_ref shape (`{ blob_id, ... }`), not by the name
        // `blob_ref` (RS item 18).
        const granted = new Set(scope.fields ?? []);
        if (
          !Object.entries(record.data).some(
            ([field, value]) =>
              granted.has(field) && isBlobRefTo(value, blobId),
          )
        )
          continue;
        return meta;
      }
      return undefined;
    };
    const inSnapshot = <T>(read: () => T) =>
      store.withReadSnapshot ? store.withReadSnapshot(read) : read();
    const meta =
      store.validate && !(await store.validate())
        ? undefined
        : inSnapshot(authorizedMeta);
    const notFound = () =>
      jsonError(
        c,
        new PdppError("blob_not_found", "blob_id is unknown or stale"),
        reqId,
      );
    if (!meta) return { error: notFound() };
    const binding =
      context.tokenKind === "client"
        ? JSON.stringify(pdppClientReadBinding(context))
        : undefined;
    // The budget is charged by `chargeReadBudget`, called by the route last:
    // only a read the grant is allowed to make and that will send bytes
    // spends it. An unknown or ungranted blob answers 404, an unsatisfiable
    // range 416 and HEAD (metadata only) answers freely, whatever the
    // grant's budget; a depleted budget answers 429 before any bytes are
    // read. A client token with no grant has no budget to charge and fails
    // closed here, for every method.
    const metered =
      !!deps.readRateLimit &&
      context.tokenKind === "client" &&
      (c.req.method === "GET" || c.req.method === "HEAD");
    const grantId = context.grant?.grant_id;
    if (metered && !grantId)
      return {
        error: jsonError(
          c,
          new PdppError("grant_revoked", "Token carries no grant to charge"),
          reqId,
        ),
      };
    const chargeReadBudget = (): Response | undefined => {
      if (!metered || !grantId) return undefined;
      const retryAfter = deps.readRateLimit!(grantId);
      if (retryAfter == null) return undefined;
      return jsonError(
        c,
        new PdppError("rate_limit_exceeded", "Too many reads for this grant"),
        reqId,
        { "Retry-After": String(retryAfter) },
      );
    };
    return {
      ok: true,
      store,
      meta,
      chargeReadBudget,
      runIfReadable: async (read) => {
        if (binding !== undefined) {
          if (deps.chainEnforcement && !(await verifyChain()).ok) return false;
          const live = await deps.auth.resolveToken(token);
          if (
            !live.active ||
            live.tokenKind !== "client" ||
            JSON.stringify(pdppClientReadBinding(live)) !== binding
          )
            return false;
        }
        if (store.validate && !(await store.validate())) return false;
        return inSnapshot(() => {
          if (!authorizedMeta()) return false;
          read();
          return true;
        });
      },
      readBytes: () => {
        if (!deps.reads && deps.readBlobBytes)
          return authorizedMeta() ? deps.readBlobBytes(blobId) : undefined;
        return inSnapshot(() =>
          authorizedMeta() ? store.getBlobBytes(blobId) : undefined,
        );
      },
      ...(store.getBlobRange &&
        !(!deps.reads && deps.readBlobBytes) && {
          readRange: (start: number, endInclusive: number) =>
            inSnapshot(() =>
              authorizedMeta()
                ? store.getBlobRange!(blobId, start, endInclusive)
                : undefined,
            ),
        }),
    };
  }

  // Hono dispatches HEAD via the GET handler and discards the body, so no separate HEAD handler is
  // needed. Content-Length always comes from blob metadata, not the actual byte read.
  app.get("/:blobId", async (c) => {
    const blobId = c.req.param("blobId");
    const authz = await authorizeBlobAccess(c, blobId);
    if ("error" in authz) return authz.error;

    const meta = authz.meta;
    const reqId = requestId();
    const headers: Record<string, string> = {
      "Request-Id": reqId,
      "PDPP-Version": PDPP_VERSION,
      "Content-Type": meta.mimeType,
      "Content-Length": String(meta.sizeBytes),
      "Cache-Control": "private, no-store",
      // spec-core §8 "Get a blob": Accept-Ranges when ranges are supported.
      "Accept-Ranges": "bytes",
    };
    // A blob_id is the SHA-256 of its bytes, so the stored digest is a strong
    // validator (RFC 9110 §8.8.3) without hashing anything per request.
    const etag = /^[\w.-]+$/.test(meta.sha256) ? `"${meta.sha256}"` : undefined;
    if (etag) headers.ETag = etag;

    // RFC 9110 §14.2: Range is defined for GET only, so HEAD ignores it.
    // HEAD answers from metadata alone: it reads no blob bytes and never
    // checks that the stored bytes are intact. Only a GET does that.
    if (c.req.method === "HEAD") {
      return c.body(null, 200, headers);
    }

    // Authorization above is complete; only now does the Range header act.
    const range = selectByteRange(
      c.req.header("Range"),
      c.req.header("If-Range"),
      meta.sizeBytes,
      etag,
    );
    if (range.kind === "unsatisfiable") {
      return jsonError(
        c,
        new PdppError(
          "range_not_satisfiable",
          "The requested range cannot be satisfied",
        ),
        reqId,
        {
          "Content-Range": `bytes */${meta.sizeBytes}`,
          // RFC 9110 §15.5.17: the 416 describes the same representation.
          "Accept-Ranges": "bytes",
          ...(etag ? { ETag: etag } : {}),
        },
      );
    }
    // The request will send bytes: now it spends a read.
    const overBudget = authz.chargeReadBudget();
    if (overBudget) return overBudget;
    const start = range.kind === "partial" ? range.first : 0;
    const stop = range.kind === "partial" ? range.last + 1 : meta.sizeBytes;
    if (range.kind === "partial") {
      headers["Content-Range"] =
        `bytes ${range.first}-${range.last}/${meta.sizeBytes}`;
      headers["Content-Length"] = String(stop - start);
    }

    // A ranged request for a blob this process already verified reads only
    // its window. Anything unexpected (no window source, a missing or resized
    // blob, a wrong-length window, a throw) drops the id and falls through to
    // the whole read below, which verifies and answers as it always did.
    let windowed: Uint8Array | undefined;
    const key = verifiedKey(authz.store, blobId, meta);
    if (
      range.kind === "partial" &&
      authz.readRange &&
      key &&
      verifiedBlobs.has(key)
    ) {
      try {
        windowed = authz.readRange(start, stop - 1);
      } catch {
        windowed = undefined;
      }
      if (windowed?.byteLength !== stop - start) {
        windowed = undefined;
        verifiedBlobs.delete(key);
      }
    }

    let bytes: Uint8Array | undefined;
    try {
      bytes = windowed ?? (await authz.readBytes());
    } catch {
      if (key) verifiedBlobs.delete(key);
      // A throwing reader must not leak past this route to app.ts's generic
      // handler, which returns a different (legacy) error shape. Map it to
      // the same fail-closed api_error without exposing the reader's detail.
      return jsonError(
        c,
        new PdppError("api_error", "Blob bytes are not available"),
        reqId,
      );
    }
    if (bytes === undefined) {
      if (key) verifiedBlobs.delete(key);
      // No byte source wired up, or the store lost the bytes for an
      // otherwise-known blob -- distinct from a genuine zero-byte blob.
      return jsonError(
        c,
        new PdppError("api_error", "Blob bytes are not available"),
        reqId,
      );
    }
    if (!windowed && bytes.byteLength !== meta.sizeBytes) {
      if (key) verifiedBlobs.delete(key);
      // The declared Content-Length must never silently misrepresent the
      // returned body. Fail closed rather than let a stale/corrupt
      // sizeBytes lie to the client about how much data follows.
      return jsonError(
        c,
        new PdppError("api_error", "Stored blob size does not match metadata"),
        reqId,
      );
    }
    if (!windowed) markVerified(key);
    // `bytes` holds the whole blob, or only the window when `windowed`.
    const base = windowed ? start : 0;
    const chunkSize = 64 * 1024;
    let offset = start;
    const body = new ReadableStream<Uint8Array>(
      {
        async pull(controller) {
          if (offset >= stop) {
            controller.close();
            return;
          }
          const end = Math.min(offset + chunkSize, stop);
          const chunk = bytes.subarray(offset - base, end - base);
          if (!(await authz.runIfReadable(() => controller.enqueue(chunk)))) {
            controller.error(new Error("blob visibility changed during read"));
            return;
          }
          offset = end;
        },
      },
      { highWaterMark: 0 },
    );
    return c.body(body, range.kind === "partial" ? 206 : 200, headers);
  });

  return app;
}

/**
 * Placeholder for the 302-signed-URL blob response variant. NOT a real
 * signed-URL service — per Architecture §8, blob distribution via signed URL
 * is gateway-native and out of this lane's scope. This function exists only
 * to document the shape a real implementation would need; it is not wired
 * into any route above.
 */
export function placeholderSignedBlobRedirectTarget(blobId: string): string {
  return `https://gateway.invalid/blobs/${encodeURIComponent(blobId)}?signature=not-implemented`;
}
