import {
  createRegistryObservationTracker,
  nextRegistryObservation,
} from "./registry-observation.js";
/**
 * Gateway adapter for the stream-sync registry calls (§2.3).
 *
 * Reads are strict: a status other than 200 or 404 throws, so a synthesized
 * row never stands in for the authoritative read. Writes are exclusive
 * `POST /v1/data`: 2xx commits (a replay of the identical row also answers
 * 2xx), 409 is a conflict, 5xx and network failures are ambiguous, and any
 * other status is a refusal.
 *
 * `postBatch` writes several rows and their conditions with one
 * `POST /v1/data/batch`; `postConditional` sends `requires` on the single
 * write. The gateway's failure bodies differ between its two routes, so
 * `requirementFailure` reads both.
 */

import {
  parseScope,
  type ControlRead,
} from "@opendatalabs/personal-server-ts-stream-sync";
import type { StampClock } from "./stamp-clock.js";
import { parseRetryAfterHeader } from "./storage-retry.js";
import { NODE_MAX_TIMER_DELAY_MS } from "./timer.js";
import { computeDataPointId } from "../sync/data-point-id.js";
import {
  isGatewayAlreadyDeletedCode,
  isGatewayHeadAbsentCode,
} from "../sync/gateway-refusal.js";
import {
  AmbiguousRegistryReplyError,
  RegistryUnavailableError,
  RegistryOverloadError,
  ChangeCursorRejectedError,
  ChangeFeedAbsentError,
  RegistryReadRefusedError,
  RegistryRefusedError,
  RegistryBatchLockLimitError,
  RegistryScopeRetiredError,
  RegistryStampAheadError,
  RegistryBatchRouteMissingError,
  changeCursorFromWire,
  changeCursorToWire,
  type ChangeCursor,
  type ConditionalPostResult,
  type ConditionalRegistryPost,
  type RegistryBatchPolicy,
  type RegistryBatchResult,
  type RegistryChangeDelta,
  type RegistryBatchRow,
  type RegistryPostResult,
  type RegistryRequirement,
  type RegistryRequirementFailure,
  type SignedRegistryBatch,
  type SignedRegistryPost,
  type StreamSyncRegistry,
} from "./ports.js";

export interface GatewayStreamSyncRegistryOptions {
  readonly gatewayUrl: string;
  readonly ownerAddress: string;
  readonly fetch?: typeof fetch;
  /** Page size for the control listing. */
  readonly listPageSize?: number;
  readonly stampClock?: StampClock;
}

interface RegistryRow {
  readonly scope?: unknown;
  readonly changedAt?: unknown;
  readonly expectedVersion?: unknown;
  readonly dataHash?: unknown;
  readonly metadataHash?: unknown;
  readonly deletedAt?: unknown;
}

function toControlRead(row: RegistryRow): ControlRead {
  const raw = row.expectedVersion;
  // Only an integer number or a plain decimal-digit string is a version;
  // Number() would also accept true, "0x2", " 2" and "1e1".
  const version =
    typeof raw === "number"
      ? raw
      : typeof raw === "string" && /^[0-9]+$/.test(raw)
        ? Number(raw)
        : Number.NaN;
  if (
    !Number.isSafeInteger(version) ||
    version < 1 ||
    typeof row.dataHash !== "string" ||
    typeof row.metadataHash !== "string"
  ) {
    throw new Error("registry row has no valid version or hashes");
  }
  return {
    found: true,
    version,
    dataHash: row.dataHash,
    metadataHash: row.metadataHash,
    deleted: typeof row.deletedAt === "string" && row.deletedAt !== "",
  };
}

function unwrap(body: unknown): RegistryRow {
  if (typeof body !== "object" || body === null) return {};
  const record = body as { data?: unknown };
  if (typeof record.data === "object" && record.data !== null) {
    return record.data as RegistryRow;
  }
  return record as RegistryRow;
}

/** Per-request read of a JSON body; `null` when it is not JSON. */
async function jsonOf(res: Response): Promise<unknown> {
  return res.json().catch(() => null);
}

const REQUIREMENT_REASONS = new Set([
  "absent",
  "deleted",
  "version-mismatch",
  "data-hash-mismatch",
]);

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null
    ? (value as Record<string, unknown>)
    : null;
}

function versionOf(value: unknown): string | null {
  return typeof value === "string" || typeof value === "number"
    ? String(value)
    : null;
}

/**
 * The failed condition of a 409, or `null` when the 409 is not one. The final
 * body, for both routes: `{ error: "precondition_failed", requires: { reason,
 * scope, latestVersion, deleted } }`. The batch prototype's older body is
 * `{ success: false, requires: { ok: false, scope, version, deleted } }`
 * (no reason); both are read.
 */
function requirementFailure(body: unknown): RegistryRequirementFailure | null {
  const record = asRecord(body);
  const requires = asRecord(record?.requires);
  if (!record || !requires) return null;
  const failed =
    record.error === "precondition_failed" || requires.ok === false;
  if (!failed || typeof requires.scope !== "string") return null;
  const reason = requires.reason;
  return {
    scope: requires.scope,
    ...(typeof reason === "string" &&
      REQUIREMENT_REASONS.has(reason) && {
        reason: reason as RegistryRequirementFailure["reason"],
      }),
    latestVersion: versionOf(requires.latestVersion ?? requires.version),
    deleted: requires.deleted === true || reason === "deleted",
  };
}

function wireRequirement(requirement: RegistryRequirement) {
  return {
    scope: requirement.scope,
    expectedVersion: requirement.expectedVersion,
    notDeleted: requirement.notDeleted,
    ...(requirement.expectedDataHash !== undefined && {
      expectedDataHash: requirement.expectedDataHash,
    }),
  };
}

const refusedRead = (message: string, status: number): Error =>
  status === 401 || status === 403
    ? new RegistryReadRefusedError(message, status)
    : new Error(message);

/** Reads the status of a reply that did not say whether the write landed. */
function ambiguousOrRefused(
  what: string,
  res: Response,
  text: string,
): AmbiguousRegistryReplyError | RegistryRefusedError {
  if (res.status >= 500 || res.status === 429) {
    return new AmbiguousRegistryReplyError(`${what} answered ${res.status}`);
  }
  return new RegistryRefusedError(
    `registry refused ${what}: ${res.status} ${text.slice(0, 200)}`,
    res.status,
  );
}

/** One row of a refused batch's reply: 201 (a replay), 409 (it lost) or 424 (not written). */
function batchRowOf(raw: unknown, scope: string): RegistryBatchRow {
  const row = asRecord(raw);
  const status = typeof row?.status === "number" ? row.status : 0;
  if (status >= 200 && status < 300) return { kind: "committed" };
  if (status === 424) return { kind: "not_written" };
  if (status === 409) {
    const hash = row?.latestDataHash;
    return {
      kind: "conflict",
      latestVersion: versionOf(row?.latestVersion),
      latestDataHash: typeof hash === "string" ? hash : null,
    };
  }
  throw new AmbiguousRegistryReplyError(
    `registry batch gave ${scope} the status ${status}`,
  );
}

/**
 * A refused batch whose body names a head answer (a tombstone row over a head
 * already deleted, or never registered) and the first row it refused, by
 * `scope`. That row lost: its head is not the one the write expected. The
 * gateway names no other row, and wrote none: they go again without it. A body
 * that names no row of the request says nothing of which lost, and is read as
 * a failed condition.
 */
function refusedByHeadAnswer(
  request: SignedRegistryBatch,
  body: unknown,
): RegistryBatchResult | null {
  const record = asRecord(body);
  if (
    !(
      isGatewayAlreadyDeletedCode(record?.code) ||
      isGatewayHeadAbsentCode(record?.code)
    ) ||
    !request.rows.some((row) => row.scope === record?.scope)
  )
    return null;
  return {
    kind: "refused",
    rows: request.rows.map((row): RegistryBatchRow =>
      row.scope === record?.scope
        ? { kind: "conflict", latestVersion: null, latestDataHash: null }
        : { kind: "not_written" },
    ),
  };
}

/** Only the read side is linked into a hosted reader. */
export function createGatewayStreamSyncReader(
  options: GatewayStreamSyncRegistryOptions,
) {
  return registryReads(options).reader;
}

function registryReads(options: GatewayStreamSyncRegistryOptions) {
  const base = options.gatewayUrl.replace(/\/+$/, "");
  const baseFetch = options.fetch ?? globalThis.fetch;
  const gatewayOrigin = new URL(base).origin;
  // TLS to the configured origin is the registry trust boundary. A synthetic
  // response without a final URL supplies no authenticated time sample.
  function fromGateway(response: Response): boolean {
    try {
      return new URL(response.url).origin === gatewayOrigin;
    } catch {
      return false;
    }
  }
  // Call only after this route's response has parsed and validated.
  function sampleValidatedResponse(response: Response): void {
    if (!fromGateway(response) || !response.ok) return;
    const raw = response.headers.get("Registry-Time-Ms");
    const ms = raw !== null && /^[0-9]+$/.test(raw) ? Number(raw) : NaN;
    if (Number.isSafeInteger(ms) && ms >= 0) options.stampClock?.refresh(ms);
  }
  function sampleRefusal(
    response: Response,
    record: Record<string, unknown>,
  ): number | null {
    const ms = record.registryTimeMs;
    if (!fromGateway(response) || !Number.isSafeInteger(ms) || Number(ms) < 0)
      return null;
    options.stampClock?.refresh(Number(ms));
    return Number(ms);
  }
  let resumeAt = 0;
  // One deadline covers every registry route, including concurrent probes and
  // writes. A later overload can extend it while another caller is waiting.
  const fetchImpl: typeof fetch = async (input, init) => {
    const signal = init?.signal;
    const isFeed = new URL(String(input)).pathname.endsWith("/v1/data/changes");
    if (isFeed && resumeAt > Date.now()) {
      throw new RegistryOverloadError(resumeAt - Date.now());
    }
    while (resumeAt > Date.now()) {
      await new Promise<void>((resolve, reject) => {
        if (signal?.aborted) return reject(signal.reason);
        const done = () => {
          signal?.removeEventListener("abort", abort);
          resolve();
        };
        const timer = setTimeout(
          done,
          Math.min(resumeAt - Date.now(), NODE_MAX_TIMER_DELAY_MS),
        );
        const abort = () => {
          clearTimeout(timer);
          signal?.removeEventListener("abort", abort);
          reject(signal?.reason);
        };
        signal?.addEventListener("abort", abort, { once: true });
      });
    }
    const response = await baseFetch(input, { ...init, redirect: "error" });
    if (response.status === 429 || response.status === 503) {
      const delay = parseRetryAfterHeader(
        response.headers.get("retry-after"),
        Date.now(),
      );
      if (delay !== undefined) {
        // Positive jitter cannot make a request earlier than the server asked.
        resumeAt = Math.max(
          resumeAt,
          Date.now() + delay * (1 + Math.random() * 0.5),
        );
        if (isFeed) {
          await response.body?.cancel().catch(() => undefined);
          throw new RegistryOverloadError(resumeAt - Date.now());
        }
      }
    }
    return response;
  };
  /**
   * A read that cannot reach the registry (a network failure or timeout) or
   * that it answers with a 5xx says nothing about the data: it is
   * unavailability, which a caller may go on offline from. Writes keep their
   * own ambiguity handling.
   */
  async function fetchForRead(
    url: string,
    signal?: AbortSignal,
  ): Promise<Response> {
    let res: Response;
    try {
      res = await fetchImpl(url, { cache: "no-store", signal });
    } catch (cause) {
      throw new RegistryUnavailableError(
        `registry unreachable: ${cause instanceof Error ? cause.message : String(cause)}`,
        { cause },
      );
    }
    if (res.status >= 500)
      throw new RegistryUnavailableError(`registry answered ${res.status}`);
    return res;
  }
  /**
   * The body of a read answer. A body that fails in transit (a dropped
   * connection, a timeout after the headers) is unavailability like a failed
   * fetch; text that arrived whole but does not parse, or has the wrong shape,
   * is a bad answer and stays a plain error.
   */
  async function bodyForRead(res: Response): Promise<unknown> {
    let text: string;
    try {
      text = await res.text();
    } catch (cause) {
      throw new RegistryUnavailableError(
        `registry unreachable: ${cause instanceof Error ? cause.message : String(cause)}`,
        { cause },
      );
    }
    return JSON.parse(text);
  }
  const { observe, observedHead } = createRegistryObservationTracker();
  const pageSize = options.listPageSize ?? 500;

  type OwnerRow = { scope: string; read: ControlRead };

  /** Listing and change probes accept exactly the same owner-page envelope. */
  function parseOwnerPage(
    body: unknown,
    pageNumber?: number,
  ): {
    dataPoints: RegistryRow[];
    streamRows: OwnerRow[];
    nextCursor: string | null;
  } {
    const envelope = body as {
      data?: { dataPoints?: RegistryRow[] };
      pagination?: { hasMore?: boolean; nextCursor?: string | null };
    } | null;
    const dataPoints = envelope?.data?.dataPoints;
    if (!Array.isArray(dataPoints))
      throw new Error("registry listing has no data point array");
    const streamRows: OwnerRow[] = [];
    for (const [rowIndex, row] of dataPoints.entries()) {
      if (!row || typeof row.scope !== "string" || row.scope.trim() === "")
        throw new Error("registry listing has a row without a scope");
      // Legacy rows outside the stream-sync grammar are kept in the owner's
      // raw page but do not need the stream-sync row contract.
      if (parseScope(row.scope) === null) continue;
      try {
        streamRows.push({ scope: row.scope, read: toControlRead(row) });
      } catch (cause) {
        // Name the page and row, so a bad in-scope row can be found.
        throw pageNumber === undefined
          ? cause
          : new Error(
              `registry row has no valid version or hashes (owner listing page ${pageNumber}, row ${rowIndex + 1})`,
              { cause },
            );
      }
    }
    const page = envelope?.pagination;
    if (typeof page?.hasMore !== "boolean")
      throw new Error("registry listing has no valid pagination marker");
    if (page.hasMore === false)
      return { dataPoints, streamRows, nextCursor: null };
    if (typeof page.nextCursor !== "string" || page.nextCursor === "")
      throw new Error(
        "registry listing says more rows follow but gives no cursor",
      );
    return { dataPoints, streamRows, nextCursor: page.nextCursor };
  }

  /** Bound each page through body validation, even if fetch ignores abort. */
  async function fetchOwnerPage(
    url: string,
    pageNumber: number,
    signal?: AbortSignal,
  ) {
    const controller = new AbortController();
    const pageSignal = signal
      ? AbortSignal.any([signal, controller.signal])
      : controller.signal;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const expired = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => {
        const error = new RegistryUnavailableError(
          "registry listing page deadline exceeded",
        );
        controller.abort(error);
        reject(error);
      }, 30_000);
    });
    try {
      const read = fetchForRead(url, pageSignal).then(async (res) => {
        if (!res.ok) {
          throw refusedRead(
            `registry listing failed: ${res.status}`,
            res.status,
          );
        }
        const page = parseOwnerPage(await bodyForRead(res), pageNumber);
        pageSignal.throwIfAborted();
        return { res, page };
      });
      return await Promise.race([read, expired]);
    } finally {
      clearTimeout(timer);
    }
  }

  /** Page through every owner row. */
  async function fetchOwnerRows(signal?: AbortSignal): Promise<OwnerRow[]> {
    const observed = nextRegistryObservation();
    const out: OwnerRow[] = [];
    const seenCursors = new Set<string>();
    let cursor: string | null = null;
    let pageNumber = 0;
    do {
      pageNumber += 1;
      signal?.throwIfAborted();
      const params = new URLSearchParams({
        user: options.ownerAddress,
        includeDeleted: "true",
        limit: String(pageSize),
      });
      if (cursor !== null) params.set("cursor", cursor);
      const { res, page } = await fetchOwnerPage(
        `${base}/v1/data?${params.toString()}`,
        pageNumber,
        signal,
      );
      signal?.throwIfAborted();
      for (const row of page.streamRows) {
        observe(row.scope, row.read, observed);
        out.push(row);
      }
      cursor = page.nextCursor;
      if (cursor !== null) {
        if (seenCursors.has(cursor))
          throw new Error("registry listing repeated a cursor");
        seenCursors.add(cursor);
      }
      sampleValidatedResponse(res);
    } while (cursor !== null);
    return out;
  }

  // Callers that list at the same moment (a cycle applies every connection at
  // once, and each lists the owner's rows) share listings. A listing that is
  // already out began before a later caller's call, so that caller cannot take
  // it: it would not reflect what was written since. Such callers wait for the
  // next listing, and every caller that arrives while it is out takes that
  // same one. The listings of N concurrent callers are at most two requests,
  // each taken after the call of every caller that uses it.
  let listingOut: Promise<OwnerRow[]> | undefined;
  let listingNext: Promise<OwnerRow[]> | undefined;
  function startListing(): Promise<OwnerRow[]> {
    const listing = fetchOwnerRows();
    listingOut = listing;
    const done = () => {
      if (listingOut === listing) listingOut = undefined;
    };
    listing.then(done, done);
    return listing;
  }
  function ownerRows(): Promise<OwnerRow[]> {
    if (listingNext !== undefined) return listingNext;
    if (listingOut === undefined) return startListing();
    listingNext = listingOut
      .then(
        () => undefined,
        () => undefined,
      )
      .then(() => {
        listingNext = undefined;
        return startListing();
      });
    return listingNext;
  }

  /** Every owner row whose scope `keep` accepts. */
  async function listRows(
    keep: (scope: string) => boolean,
    signal?: AbortSignal,
  ) {
    return (await (signal ? fetchOwnerRows(signal) : ownerRows())).filter(
      (row) => keep(row.scope),
    );
  }

  const absentFeed = (status?: number) =>
    new ChangeFeedAbsentError(
      status === undefined
        ? "registry has no change route"
        : `registry has no change route: ${status}`,
    );

  const reader: Omit<StreamSyncRegistry, "post"> = {
    observedHead,
    recordCommittedControl: observe,
    async read(scope, signal) {
      const observed = nextRegistryObservation();
      const id = computeDataPointId(options.ownerAddress, scope);
      const res = await fetchForRead(
        `${base}/v1/data/${id}?includeDeleted=true`,
        signal,
      );
      if (res.status === 404) return observe(scope, { found: false }, observed);
      if (res.status !== 200) {
        throw refusedRead(
          `registry read of ${scope} failed: ${res.status}`,
          res.status,
        );
      }
      const read = toControlRead(unwrap(await bodyForRead(res)));
      sampleValidatedResponse(res);
      return observe(scope, read, observed);
    },

    listControlRows: (signal) =>
      listRows((scope) => parseScope(scope)?.kind === "control", signal),

    listStreamRows: (connector) =>
      listRows((scope) => {
        const parsed = parseScope(scope);
        return parsed?.kind === "stream" && parsed.connector === connector;
      }),

    async probeChange(signal) {
      const params = new URLSearchParams({
        user: options.ownerAddress,
        includeDeleted: "true",
        limit: "1",
      });
      const res = await fetchImpl(`${base}/v1/data?${params.toString()}`, {
        ...(signal && { signal }),
      });
      if (!res.ok) {
        throw new Error(`registry change probe failed: ${res.status}`);
      }
      const page = parseOwnerPage(await bodyForRead(res));
      const newest = page.dataPoints[0];
      if (newest === undefined) {
        sampleValidatedResponse(res);
        return null;
      }
      // Newest change first (`changedAt`, then id): the gateway stamps it on
      // every write, tombstone and revive of a row. The marker fingerprints
      // this one row. Another row stamped in the same millisecond leaves it
      // unchanged, so equal markers are not proof of "nothing changed": the
      // caller's timer cycle, or the push's position, is the completeness guarantee.
      if (typeof newest.changedAt !== "string" || newest.changedAt === "") {
        return undefined;
      }
      const marker = `${newest.changedAt}|${String(asRecord(newest)?.id)}|${String(newest.expectedVersion)}`;
      sampleValidatedResponse(res);
      return marker;
    },

    async waitForChange(after, waitMs, signal, since) {
      const observed = nextRegistryObservation();
      const params = new URLSearchParams({ user: options.ownerAddress });
      if (after !== undefined) {
        params.set("after", changeCursorToWire(after));
        params.set("wait", String(Math.max(0, Math.round(waitMs / 1000))));
      }
      if (since !== undefined) params.set("since", changeCursorToWire(since));
      const res = await fetchImpl(
        `${base}/v1/data/changes?${params.toString()}`,
        { signal },
      );
      // "No such route" is learned from the response, never remembered here:
      // the caller decides when to ask again (the push waits one held period),
      // so a gateway upgrade is found without a restart. A gateway without the
      // route is told apart by what it answers: 404 or 405, or the 400 its
      // `/v1/data/:dataPointId` handler gives the id `changes` ("Invalid
      // dataPointId..."). Any other 400 is the change route refusing this
      // request (the route's own errors name `user`, `after`, `wait` or `since`): a
      // failure that may pass, not an absence.
      // A 400's message is read once: it tells a legacy route's refusal and the
      // change route's refusal of a cursor apart from any other 400.
      const refusal = res.status === 400 ? await refusalMessage(res) : "";
      if (
        res.status === 404 ||
        res.status === 405 ||
        refusal.startsWith(LEGACY_REFUSAL)
      ) {
        throw absentFeed(res.status);
      }
      if (/^Invalid (after|since):/.test(refusal)) {
        throw new ChangeCursorRejectedError(
          `registry change wait failed: 400 ${refusal}`,
        );
      }
      if (!res.ok) {
        throw new Error(`registry change wait failed: ${res.status}`);
      }
      const body = (await res.json()) as {
        cursor?: unknown;
        changed?: unknown;
        delta?: unknown;
      };
      // The cursor is the gateway's and means nothing here: any non-empty
      // string is kept as it came. An answer without one (a gateway that
      // sends the older `seq`) is no answer.
      if (
        typeof body.cursor !== "string" ||
        body.cursor === "" ||
        typeof body.changed !== "boolean"
      ) {
        throw new Error("registry change answer is not {cursor, changed}");
      }
      const cursor = changeCursorFromWire(body.cursor);
      // A changed answer to a request that sent `since` carries its delta
      // (rows or reset), a reset when `since` or `after` belongs to another
      // database epoch. One that does not, or carries another request's, or
      // one this client cannot read, fails the request: the push then pokes a
      // full pull on its next answer.
      if (!body.changed || since === undefined) {
        sampleValidatedResponse(res);
        return { cursor, changed: body.changed };
      }
      const delta = parseDelta(body.delta, since, cursor, observed, observe);
      if (delta === undefined)
        throw new Error(
          `registry change answer has no readable delta for since=${changeCursorToWire(since)}`,
        );
      sampleValidatedResponse(res);
      return { cursor, changed: true, delta };
    },

    listOwnerRows: () => listRows(() => true),
  };
  return { reader, base, fetchImpl, sampleRefusal, sampleValidatedResponse };
}

export function createGatewayStreamSyncRegistry(
  options: GatewayStreamSyncRegistryOptions,
): StreamSyncRegistry {
  const { reader, base, fetchImpl, sampleRefusal, sampleValidatedResponse } =
    registryReads(options);
  let batchPolicy: RegistryBatchPolicy | undefined;
  /** The one policy read of this process; cleared when it got no answer. */
  let policyRead: Promise<RegistryBatchPolicy | undefined> | undefined;

  /** One `POST /v1/data`, with `requires` when the caller has conditions. */
  async function sendPost(
    request: SignedRegistryPost,
    requires: readonly RegistryRequirement[] | undefined,
    signal?: AbortSignal,
  ): Promise<ConditionalPostResult> {
    let res: Response;
    try {
      res = await fetchImpl(`${base}/v1/data`, {
        method: "POST",
        signal,
        headers: {
          "content-type": "application/json",
          authorization: `Web3Signed ${request.signature}`,
        },
        body: JSON.stringify({
          ownerAddress: request.ownerAddress,
          scope: request.scope,
          dataHash: request.dataHash,
          metadataHash: request.metadataHash,
          ...(request.metadata === undefined
            ? {}
            : { metadata: request.metadata }),
          expectedVersion: request.expectedVersion,
          exclusive: true,
          ...(requires && { requires: requires.map(wireRequirement) }),
        }),
      });
    } catch (cause) {
      throw new AmbiguousRegistryReplyError(
        `registry POST of ${request.scope} got no reply: ${(cause as Error).message}`,
      );
    }
    if (res.status >= 200 && res.status < 300) {
      const body = asRecord(await jsonOf(res));
      if (
        body?.success === true &&
        body.dataPointId ===
          computeDataPointId(request.ownerAddress, request.scope) &&
        String(body.expectedVersion) === request.expectedVersion
      )
        sampleValidatedResponse(res);
      return { kind: "committed" };
    }
    if (res.status === 409) {
      const body = await jsonOf(res);
      const record = asRecord(body);
      if (
        record?.error === "scope-retired" &&
        typeof record.lifetime === "string"
      )
        throw new RegistryScopeRetiredError(record.lifetime);
      if (record?.code === "STAMP_AHEAD_OF_REGISTRY") {
        const registryTimeMs = sampleRefusal(res, record);
        throw new RegistryStampAheadError(registryTimeMs);
      }
      const failure = requirementFailure(body);
      if (failure) return { kind: "precondition_failed", failure };
      const latest = asRecord(body)?.latestVersion;
      return { kind: "conflict", latestVersion: versionOf(latest) };
    }
    throw ambiguousOrRefused(
      `POST of ${request.scope}`,
      res,
      await res.text().catch(() => ""),
    );
  }

  /** A refused batch (409 `conflict`): one result per row, in request order. */
  function refusedRowsOf(
    request: SignedRegistryBatch,
    body: unknown,
  ): RegistryBatchResult {
    const results = asRecord(body)?.results;
    if (!Array.isArray(results)) {
      throw new AmbiguousRegistryReplyError(
        "registry batch reply has no results",
      );
    }
    const byScope = new Map<string, unknown>();
    for (const result of results) {
      const scope = asRecord(result)?.scope;
      if (typeof scope === "string") byScope.set(scope, result);
    }
    const rows = request.rows.map((row) => {
      if (!byScope.has(row.scope)) {
        throw new AmbiguousRegistryReplyError(
          `registry batch reply has no result for ${row.scope}`,
        );
      }
      return batchRowOf(byScope.get(row.scope), row.scope);
    });
    if (!rows.some((row) => row.kind === "conflict")) {
      throw new AmbiguousRegistryReplyError(
        "registry refused a batch without naming the row that lost",
      );
    }
    return { kind: "refused", rows };
  }

  return {
    ...reader,
    async post(
      request: SignedRegistryPost,
      signal?: AbortSignal,
    ): Promise<RegistryPostResult> {
      const result = await sendPost(request, undefined, signal);
      // Without `requires` the gateway has no condition to fail.
      if (result.kind === "precondition_failed") {
        throw new RegistryRefusedError(
          `registry answered a precondition failure to ${request.scope}, which sent none`,
          409,
        );
      }
      return result;
    },

    postConditional(
      request: ConditionalRegistryPost,
    ): Promise<ConditionalPostResult> {
      return sendPost(request, request.requires);
    },

    async postBatch(
      request: SignedRegistryBatch,
      signal?: AbortSignal,
    ): Promise<RegistryBatchResult> {
      let res: Response;
      try {
        res = await fetchImpl(`${base}/v1/data/batch`, {
          method: "POST",
          signal,
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            ownerAddress: request.ownerAddress,
            rows: request.rows.map((row) => ({
              scope: row.scope,
              dataHash: row.dataHash,
              metadataHash: row.metadataHash,
              ...(row.metadata === undefined ? {} : { metadata: row.metadata }),
              expectedVersion: row.expectedVersion,
              signature: row.signature,
              ...(row.expectedHeadAbsent !== undefined && {
                expectedHeadAbsent: row.expectedHeadAbsent,
              }),
              ...(row.expectedHeadDataHash !== undefined && {
                expectedHeadDataHash: row.expectedHeadDataHash,
              }),
            })),
            requires: request.requires.map(wireRequirement),
          }),
        });
      } catch (cause) {
        throw new AmbiguousRegistryReplyError(
          `registry batch POST got no reply: ${(cause as Error).message}`,
        );
      }
      // Nothing is written by a request the gateway has no route for.
      if (res.status === 404 || res.status === 405) {
        throw new RegistryBatchRouteMissingError(`HTTP ${res.status}`);
      }
      // Every answer of the route, errors included, carries the bounds.
      batchPolicy =
        parseBatchPolicy(res.headers.get("batch-policy")) ?? batchPolicy;
      const what = `batch POST of ${request.rows.length} rows`;
      if (res.status === 409) {
        // Nothing was written: a row lost (`conflict`), or a condition failed.
        // A body without the detail is a failed condition: the caller reads
        // the row.
        const body = await jsonOf(res);
        const record = asRecord(body);
        if (
          record?.error === "scope-retired" &&
          typeof record.lifetime === "string"
        )
          throw new RegistryScopeRetiredError(record.lifetime);
        if (record?.code === "STAMP_AHEAD_OF_REGISTRY") {
          const registryTimeMs = sampleRefusal(res, record);
          throw new RegistryStampAheadError(registryTimeMs);
        }
        if (asRecord(body)?.error === "conflict") {
          return refusedRowsOf(request, body);
        }
        const headRefused = refusedByHeadAnswer(request, body);
        if (headRefused) return headRefused;
        return {
          kind: "precondition_failed",
          failure: requirementFailure(body),
        };
      }
      if (res.status === 422) {
        const body = asRecord(await jsonOf(res.clone()));
        if (
          body?.code === "batch_lock_limit" &&
          typeof body.lockedScopes === "number" &&
          typeof body.limit === "number"
        )
          throw new RegistryBatchLockLimitError(body.lockedScopes, body.limit);
      }
      if (res.status < 200 || res.status >= 300) {
        throw ambiguousOrRefused(what, res, await res.text().catch(() => ""));
      }
      // A commit says so, and gives every row the status 201 (written now, or
      // a replay of a stored version). A 2xx body that does not (a proxy's
      // page) may come from something other than the route. A route that
      // predates all-or-nothing answers 200 `success: true` with a 409 row
      // beside stored ones: that row lost, so the batch is not a commit.
      const body = asRecord(await jsonOf(res));
      const results = body?.results;
      const everyRowStored =
        Array.isArray(results) &&
        request.rows.every((row) =>
          results.some(
            (result) =>
              asRecord(result)?.scope === row.scope &&
              asRecord(result)?.status === 201,
          ),
        );
      if (body?.success !== true || !everyRowStored) {
        throw new AmbiguousRegistryReplyError(
          `${what} answered ${res.status} without a commit of every row`,
        );
      }
      sampleValidatedResponse(res);
      return { kind: "committed" };
    },

    async refreshStampClock() {
      // A missing log answers 404, which supplies no trusted clock sample.
      // A fresh preflight is successful even before the first publication;
      // unlike readBatchPolicy it must not return the cached policy.
      let response: Response;
      try {
        response = await fetchImpl(`${base}/v1/data/batch`, {
          method: "OPTIONS",
        });
      } catch (cause) {
        throw new RegistryUnavailableError(
          `registry clock contact got no reply: ${(cause as Error).message}`,
        );
      }
      if (response.status !== 204 || (await response.text()) !== "")
        throw new RegistryUnavailableError(
          `registry clock contact answered ${response.status}`,
        );
      sampleValidatedResponse(response);
    },

    batchPolicy: () => batchPolicy,

    readBatchPolicy(signal) {
      if (batchPolicy !== undefined) return Promise.resolve(batchPolicy);
      // The route sets `Batch-Policy` before it answers a preflight, so an
      // OPTIONS request reads it without writing. Only two answers are kept
      // for the process's lifetime: the header, and a 404 or 405 (no batch
      // route). Any other answer says nothing lasting, so the next call asks
      // again: an error status is no answer, and a success without the header
      // is no policy for now.
      const read = () =>
        fetchImpl(`${base}/v1/data/batch`, { method: "OPTIONS", signal })
          .catch((cause: unknown) => {
            throw new AmbiguousRegistryReplyError(
              `registry batch policy read got no reply: ${(cause as Error).message}`,
            );
          })
          .then(async (res) => {
            if (res.status === 404 || res.status === 405) return undefined;
            if (res.status < 200 || res.status >= 300) {
              if (!signal) policyRead = undefined;
              throw new AmbiguousRegistryReplyError(
                `registry batch policy read answered ${res.status}`,
              );
            }
            const policy = parseBatchPolicy(res.headers.get("batch-policy"));
            if (policy !== undefined) {
              if (res.status === 204 && (await res.text()) === "")
                sampleValidatedResponse(res);
              batchPolicy = policy;
              return policy;
            }
            if (!signal) policyRead = undefined;
            return undefined;
          })
          .catch((error: unknown) => {
            if (!signal) policyRead = undefined;
            throw error;
          });
      if (signal) return read();
      policyRead ??= read();
      return policyRead;
    },
  };
}

/**
 * The `delta` of a changed answer, or `undefined` when there is none or it is
 * not the delta of this request (another `since`) or not well formed (the
 * caller refuses the answer). Rows are
 * read as the listing's rows are: a row whose version or hashes are not valid
 * makes the whole delta unreadable, never a partial one.
 */
function parseDelta(
  value: unknown,
  since: ChangeCursor,
  cursor: ChangeCursor,
  observed: number,
  observe: ReturnType<typeof createRegistryObservationTracker>["observe"],
): RegistryChangeDelta | undefined {
  const delta = asRecord(value);
  // Equality only: the gateway answers for the `since` it was sent.
  if (!delta || delta.since !== changeCursorToWire(since)) return undefined;
  if (delta.reset === true) return { since, cursor, reset: true };
  if (
    delta.reset !== false ||
    !Array.isArray(delta.rows) ||
    !Array.isArray(delta.gone) ||
    typeof delta.serversChanged !== "boolean" ||
    !delta.gone.every((id) => typeof id === "string")
  )
    return undefined;
  const rows: { scope: string; read: ControlRead }[] = [];
  for (const raw of delta.rows) {
    const row = asRecord(raw);
    if (!row || typeof row.scope !== "string") return undefined;
    try {
      rows.push({
        scope: row.scope,
        read: observe(row.scope, toControlRead(row), observed),
      });
    } catch {
      return undefined;
    }
  }
  return {
    since,
    cursor,
    reset: false,
    rows,
    gone: delta.gone as string[],
    serversChanged: delta.serversChanged,
  };
}

const LEGACY_REFUSAL = "Invalid dataPointId";

/**
 * The `error` text of a 400, or "" when the body has none. A gateway without
 * the change route answers its `/v1/data/:dataPointId` handler's refusal of
 * the id `changes` ("Invalid dataPointId..."); the change route's own 400s say
 * "Invalid user", "Invalid after", "Invalid wait" or "Invalid since".
 */
async function refusalMessage(res: Response): Promise<string> {
  try {
    const body = (await res.json()) as { error?: unknown };
    return typeof body.error === "string" ? body.error : "";
  } catch {
    return "";
  }
}

/**
 * `Batch-Policy: rows=<R>;bytes=<B>;requires=<Q>[;lockedScopes=<L>]`.
 * `undefined` when the header is absent or a recognized field is not a
 * positive integer: a client that cannot read the bounds keeps its last
 * policy. Unknown fields are ignored regardless of their value format.
 */
export function parseBatchPolicy(
  header: string | null,
): RegistryBatchPolicy | undefined {
  if (header === null) return undefined;
  const fields = new Map<string, number>();
  for (const part of header.split(";")) {
    const trimmed = part.trim();
    const eq = trimmed.indexOf("=");
    const key = (eq === -1 ? trimmed : trimmed.slice(0, eq)).trim();
    const value = eq === -1 ? undefined : trimmed.slice(eq + 1);
    if (
      key !== "rows" &&
      key !== "bytes" &&
      key !== "requires" &&
      key !== "lockedScopes"
    )
      continue;
    if (value === undefined || !/^[1-9]\d*$/.test(value)) return undefined;
    fields.set(key, Number(value));
  }
  const rows = fields.get("rows");
  const requires = fields.get("requires");
  const bytes = fields.get("bytes");
  if (
    rows === undefined ||
    requires === undefined ||
    bytes === undefined ||
    !Number.isSafeInteger(rows) ||
    !Number.isSafeInteger(requires) ||
    !Number.isSafeInteger(bytes)
  )
    return undefined;
  // An older gateway sends no optional lock budget. A value outside the safe
  // integer range is omitted rather than rounded.
  const lockedScopes = fields.get("lockedScopes");
  return {
    rows,
    requires,
    bytes,
    ...(lockedScopes !== undefined &&
      Number.isSafeInteger(lockedScopes) && { lockedScopes }),
  };
}
