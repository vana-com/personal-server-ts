import { createSyncReferences, selectSyncChange } from "./sync-selection.js";
import {
  assertListCursorSort,
  cursorPosition,
  compareListPositions,
  listPosition,
  listSnapshotPage,
  compareRecordIdentity,
  decodeListCursor,
  decodeSyncPageCursor,
  listSortTag,
  type ListPosition,
} from "./list-page.js";
import { sha256Hex } from "../../pdpp/crypto.js";
import { encodeRecordKey, RecordKeyError } from "./record-key.js";
import type {
  ReplaceStreamInput,
  ReplaceStreamResult,
} from "../../pdpp-http/record-binding.js";
import { timeSortKey } from "../../pdpp/time.js";
import type { PdppRecordStore } from "./interface.js";
import {
  planIngest,
  summarizeIngest,
  type RecordDataValidator,
} from "./ingest-plan.js";
import {
  decodeCursor,
  encodeCursor,
  type ChangesSinceCursorPayload,
} from "./cursor.js";
import {
  BlobConflictError,
  CursorExpiredError,
  InvalidCursorError,
  type ChangesSinceOptions,
  type ChangesSincePage,
  type IngestOutcome,
  type IngestResult,
  type ListRecordsOptions,
  type ListRecordsPage,
  type PdppBlobMeta,
  type PdppRecordEnvelopeInput,
  type PdppRecordRow,
  type PdppStoredRecord,
  type PdppTombstoneRecord,
  type StreamListing,
  type StreamSemantics,
} from "./types.js";
import { InvalidCursorSyntaxError } from "./cursor.js";

function blobIdForBytes(bytes: Uint8Array): string {
  return `sha256:${sha256Hex(bytes)}`;
}

type RowKey = string; // `${instance}\0${stream}\0${recordKey}`

function rowKey(instance: string, stream: string, recordKey: string): RowKey {
  return `${instance}\0${stream}\0${recordKey}`;
}

function parseOffset(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new InvalidCursorError();
  }
  return value;
}

/** A history entry: every version ever written for a row, in write order. */
interface HistoryEntry {
  instance: string;
  stream: string;
  recordKey: string;
  version: number;
  writtenAt: string; // monotonic wall-clock at write time (for changes_since horizon)
  /** Present on persisted snapshots that can resume bound cursors. */
  cursorMark?: string;
  row: PdppRecordRow;
}

export interface MemoryRecordSnapshot {
  epoch: string;
  writeClock: number;
  history: HistoryEntry[];
  /** Replacements can establish an empty stream without a history row. */
  replacedStreams?: [string, string][];
  blobs: [string, PdppBlobMeta][];
  blobBytes: [string, Uint8Array][];
}

export interface MemoryPdppRecordStore extends PdppRecordStore {
  snapshot(): MemoryRecordSnapshot;
  replaceStream(input: ReplaceStreamInput): ReplaceStreamResult;
  hasStreamWrites(instance: string, stream: string): boolean;
}

export function createMemoryRecordStore(
  snapshot?: MemoryRecordSnapshot,
): MemoryPdppRecordStore {
  const current = new Map<RowKey, PdppRecordRow>();
  const history = (snapshot?.history ?? []).map((entry) => ({
    ...entry,
    cursorMark: entry.cursorMark ?? globalThis.crypto.randomUUID(),
  }));
  const marks = new Map(
    history.map((entry) => [entry.writtenAt, entry.cursorMark]),
  );
  const replacedStreams = new Map(
    snapshot?.replacedStreams?.map(([instance, stream]) => [
      rowKey(instance, stream, ""),
      [instance, stream] satisfies [string, string],
    ]),
  );
  const writtenStreams = new Set(replacedStreams.keys());
  for (const entry of history) {
    writtenStreams.add(rowKey(entry.instance, entry.stream, ""));
    current.set(
      rowKey(entry.instance, entry.stream, entry.recordKey),
      entry.row,
    );
  }
  const blobs = new Map(snapshot?.blobs);
  const blobBytes = new Map(snapshot?.blobBytes);
  const epoch = snapshot?.epoch ?? globalThis.crypto.randomUUID();
  let listSnapshot:
    | {
        key: string;
        rows: PdppStoredRecord[];
        erasureClock: number;
        erased: Set<RowKey>;
      }
    | undefined;
  let writeClock = snapshot?.writeClock ?? 0;

  function nextWriteTimestamp(): string {
    writeClock += 1;
    // Encode as an ISO-ish sortable string using the logical clock so
    // multiple writes within the same millisecond still order correctly.
    return new Date(writeClock).toISOString();
  }

  const emptyHorizon = new Date(0).toISOString();
  const currentHorizon = () => history.at(-1)?.writtenAt ?? emptyHorizon;

  function append(entry: Omit<HistoryEntry, "cursorMark">) {
    const cursorMark = globalThis.crypto.randomUUID();
    history.push({ ...entry, cursorMark });
    marks.set(entry.writtenAt, cursorMark);
  }

  function cursorEpoch(horizon: string, since: string | null = null): string {
    const mark = (position: string) => {
      if (position === emptyHorizon) return null;
      const stored = marks.get(position);
      if (!stored) throw new CursorExpiredError();
      return stored;
    };
    return JSON.stringify([
      epoch,
      mark(horizon),
      since === null ? null : mark(since),
    ]);
  }

  function assertCursorScope(
    payload: { stream?: string; epoch?: string; horizon: string },
    stream: string,
    since: string | null = null,
  ): void {
    if (
      payload.stream !== stream ||
      payload.epoch !== cursorEpoch(payload.horizon, since)
    )
      throw new CursorExpiredError();
  }

  function ingestBatch(
    envelopes: PdppRecordEnvelopeInput[],
    streamSemantics: (stream: string, instance: string) => StreamSemantics,
    primaryKeyFields: (stream: string, instance: string) => string[],
    _binding?: { method: string; generation: number },
    validateData?: RecordDataValidator,
    atomic = false,
  ): IngestResult {
    const results: IngestOutcome[] = [];
    // Stage writes and commit them together, so a thrown error leaves no
    // partial state (the in-memory twin of the SQLite transaction). Later
    // envelopes read the staged rows, so two envelopes for one key are
    // decided in order.
    const staged = new Map<RowKey, PdppRecordRow>();
    const stagedHistory: HistoryEntry[] = [];
    const read = (key: RowKey) => staged.get(key) ?? current.get(key);

    envelopes.forEach((envelope, index) => {
      const plan = planIngest(
        index,
        envelope,
        streamSemantics(envelope.stream, envelope.instance),
        primaryKeyFields(envelope.stream, envelope.instance),
        (recordKey) => {
          const row = read(
            rowKey(envelope.instance, envelope.stream, recordKey),
          );
          if (!row) return undefined;
          return row.deleted
            ? { deleted: true, data: null }
            : { deleted: false, data: row.data };
        },
        validateData,
      );
      results.push(plan.outcome);
      if (!plan.write) return;

      const { recordKey, data } = plan.write;
      const key = rowKey(envelope.instance, envelope.stream, recordKey);
      const version = (read(key)?.version ?? 0) + 1;
      const row: PdppRecordRow =
        data === null
          ? {
              instance: envelope.instance,
              stream: envelope.stream,
              recordKey,
              version,
              deletedAt: envelope.emitted_at,
              emittedAt: envelope.emitted_at,
              deleted: true,
            }
          : {
              instance: envelope.instance,
              stream: envelope.stream,
              recordKey,
              data,
              version,
              emittedAt: envelope.emitted_at,
              deleted: false,
            };
      staged.set(key, row);
      stagedHistory.push({
        instance: envelope.instance,
        stream: envelope.stream,
        recordKey,
        version,
        writtenAt: nextWriteTimestamp(),
        row,
      });
    });

    if (atomic && results.some((result) => result.outcome === "rejected"))
      return summarizeIngest(results);
    for (const [key, row] of staged) current.set(key, row);
    for (const row of staged.values())
      writtenStreams.add(rowKey(row.instance, row.stream, ""));
    for (const entry of stagedHistory) append(entry);

    return summarizeIngest(results);
  }

  function replaceStream(input: ReplaceStreamInput): ReplaceStreamResult {
    const seen = new Set<string>();
    const rejected: IngestOutcome[] = [];
    input.envelopes.forEach((envelope, index) => {
      try {
        const key = encodeRecordKey(envelope.key);
        if (seen.has(key))
          rejected.push({
            index,
            outcome: "rejected",
            reason: "duplicate key in snapshot",
          });
        seen.add(key);
      } catch (error) {
        if (!(error instanceof RecordKeyError)) throw error;
        rejected.push({ index, outcome: "rejected", reason: error.message });
      }
    });
    if (rejected.length)
      return { ...summarizeIngest(rejected), applied: false, deleted: 0 };
    const missing = [...current.values()].filter(
      (row) =>
        !row.deleted &&
        row.instance === input.instance &&
        row.stream === input.stream &&
        !seen.has(row.recordKey),
    );
    const result = ingestBatch(
      input.envelopes,
      () => "mutable_state",
      () => input.primaryKey,
      undefined,
      input.validateData,
      true,
    );
    if (result.rejected.length)
      return { ...result, applied: false, deleted: 0 };
    for (const row of missing)
      deleteRecord(
        row.instance,
        row.stream,
        row.recordKey,
        input.emittedAt,
        "mutable_state",
      );
    const key = rowKey(input.instance, input.stream, "");
    if (!writtenStreams.has(key)) {
      writtenStreams.add(key);
      replacedStreams.set(key, [input.instance, input.stream]);
    }
    return { ...result, applied: true, deleted: missing.length };
  }

  function getRecord(
    instance: string,
    stream: string,
    recordKey: string,
  ): PdppStoredRecord | undefined {
    const row = current.get(rowKey(instance, stream, recordKey));
    if (!row || row.deleted) return undefined;
    return row;
  }

  function listRecords(
    stream: string,
    options: ListRecordsOptions,
  ): ListRecordsPage {
    let after: ListPosition | undefined;
    let horizon = currentHorizon();
    if (options.cursor) {
      const payload = decodeListCursor(options.cursor);
      assertCursorScope(payload, stream);
      if (payload.order !== options.order) throw new InvalidCursorError();
      assertListCursorSort(payload, options.sort);
      horizon = payload.horizon;
      after = cursorPosition(payload, options.sort);
    }
    const compare = (a: ListPosition, b: ListPosition) =>
      compareListPositions(a, b, options.order, options.sort);
    const snapshotKey = JSON.stringify([
      stream,
      [...new Set(options.instanceIds)].sort(),
      horizon,
      options.order,
      listSortTag(options.sort),
    ]);
    // One bounded cache of raw row references prevents repeated sorting for a
    // page walk. It holds no disclosure decision and is rebuilt from history
    // after eviction, so concurrent traversals retain their own fixed horizons.
    if (listSnapshot?.key !== snapshotKey) {
      const snapshot = new Map<RowKey, PdppRecordRow>();
      const instances = new Set(options.instanceIds);
      for (const entry of history) {
        if (
          entry.stream === stream &&
          instances.has(entry.instance) &&
          entry.writtenAt <= horizon
        ) {
          snapshot.set(
            rowKey(entry.instance, stream, entry.recordKey),
            entry.row,
          );
        }
      }
      listSnapshot = {
        key: snapshotKey,
        erasureClock: -1,
        erased: new Set(),
        rows: Array.from(snapshot.values())
          .filter((row): row is PdppStoredRecord => !row.deleted)
          .map((row) => ({ row, position: listPosition(row, options.sort) }))
          .sort((a, b) => compare(a.position, b.position))
          .map(({ row }) => row),
      };
    }
    if (listSnapshot.erasureClock !== writeClock) {
      listSnapshot.erased = new Set(
        history
          .filter((entry) => entry.row.deleted && entry.writtenAt > horizon)
          .map((entry) =>
            rowKey(entry.instance, entry.stream, entry.recordKey),
          ),
      );
      listSnapshot.erasureClock = writeClock;
    }
    const erased = listSnapshot.erased;
    const rows = listSnapshot.rows;
    // Rows are sorted in the requested order; start after the cursor's
    // position (the first row that compares greater).
    let start = 0;
    if (after) {
      let low = 0,
        high = rows.length;
      while (low < high) {
        const middle = Math.floor((low + high) / 2);
        if (compare(listPosition(rows[middle], options.sort), after) <= 0)
          low = middle + 1;
        else high = middle;
      }
      start = low;
    }
    function* orderedRows(): Generator<PdppStoredRecord> {
      for (let i = start; i < rows.length; i++) yield rows[i];
    }
    return listSnapshotPage(
      orderedRows(),
      options,
      {
        stream,
        epoch: cursorEpoch(horizon),
        horizon,
      },
      (row) => erased.has(rowKey(row.instance, row.stream, row.recordKey)),
    );
  }

  function deleteRecord(
    instance: string,
    stream: string,
    recordKey: string,
    deletedAt: string,
    streamSemantics: StreamSemantics,
  ): boolean {
    // spec-core §4 "Stream semantics", `append_only`: "Explicit deletion is
    // permitted" (§8 "Delete a record"; RS item 1). Only re-emitted
    // duplicates are no-ops, at ingest.
    void streamSemantics;
    const key = rowKey(instance, stream, recordKey);
    const existing = current.get(key);
    if (!existing || existing.deleted) return false;

    const version = existing.version + 1;
    const tombstone: PdppTombstoneRecord = {
      instance,
      stream,
      recordKey,
      version,
      deletedAt,
      emittedAt: deletedAt,
      deleted: true,
    };
    current.set(key, tombstone);
    append({
      instance,
      stream,
      recordKey,
      version,
      writtenAt: nextWriteTimestamp(),
      row: tombstone,
    });
    return true;
  }

  function changesSince(
    stream: string,
    options: ChangesSinceOptions,
  ): ChangesSincePage {
    let horizon: string;
    let sinceHorizon: string | null;
    let offset = 0;
    let page: ChangesSinceCursorPayload | undefined;
    let checkpoint: ChangesSinceCursorPayload | undefined;

    if (options.cursor) {
      // Continuing an already-anchored session: horizon and sinceHorizon
      // both come from the page cursor, not re-derived from changesSince.
      const payload = decodeSyncPageCursor(options.cursor, options.order);
      horizon = payload.horizon;
      sinceHorizon = payload.sinceHorizon;
      assertCursorScope(payload, stream, sinceHorizon);
      offset = parseOffset(payload.offset);
      page = payload;
    } else if (options.changesSince) {
      let payload;
      try {
        payload = decodeCursor(options.changesSince);
      } catch (err) {
        if (err instanceof InvalidCursorSyntaxError) {
          throw new CursorExpiredError();
        }
        throw err;
      }
      if (payload.kind !== "changes_since") throw new InvalidCursorError();
      assertCursorScope(payload, stream);
      // The incoming token is the *previous* session's horizon. This
      // session's page-1 horizon is anchored fresh at "now" so writes that
      // land mid-session don't leak into this session's later pages.
      sinceHorizon = payload.horizon;
      horizon = currentHorizon();
      checkpoint = payload;
    } else {
      // First-ever sync: no baseline, every current record is "changed".
      sinceHorizon = null;
      horizon = currentHorizon();
    }

    // Every write strictly after `horizon` is excluded from every page of
    // this session (session-horizon anchoring) — new writes surface only
    // via the next session's `changes_since`.
    const relevant = history.filter(
      (entry) =>
        entry.stream === stream &&
        options.instanceIds.includes(entry.instance) &&
        entry.writtenAt <= horizon,
    );

    const latestAsOfHorizon = new Map<string, HistoryEntry>();
    for (const entry of relevant) {
      const k = rowKey(entry.instance, entry.stream, entry.recordKey);
      const prior = latestAsOfHorizon.get(k);
      if (!prior || entry.version > prior.version) {
        latestAsOfHorizon.set(k, entry);
      }
    }

    const references = createSyncReferences<string>({
      options,
      history: {
        at: (instance, targetStream, recordKey, at) => {
          let latest: HistoryEntry | undefined;
          for (const h of history) {
            if (
              h.instance === instance &&
              h.stream === targetStream &&
              h.recordKey === recordKey &&
              h.writtenAt <= at &&
              (!latest || h.version > latest.version)
            )
              latest = h;
          }
          return latest && !latest.row.deleted ? latest.row : undefined;
        },
        deletedAfter: (instance, targetStream, recordKey, at) =>
          history.some(
            (h) =>
              h.row.deleted &&
              h.writtenAt > at &&
              h.instance === instance &&
              h.stream === targetStream &&
              h.recordKey === recordKey,
          ),
      },
      horizon,
      sinceHorizon,
      page,
      checkpoint,
    });

    const changed: PdppRecordRow[] = [];
    for (const entry of latestAsOfHorizon.values()) {
      let written = true;
      if (sinceHorizon !== null) {
        written = history.some(
          (h) =>
            h.stream === entry.stream &&
            h.recordKey === entry.recordKey &&
            h.instance === entry.instance &&
            h.writtenAt > sinceHorizon &&
            h.writtenAt <= horizon,
        );
        if (!written && !references.candidate(entry.row)) continue;
      }

      const previous =
        sinceHorizon === null
          ? undefined
          : relevant
              .filter(
                (h) =>
                  h.instance === entry.instance &&
                  h.recordKey === entry.recordKey &&
                  h.writtenAt <= sinceHorizon,
              )
              .at(-1)?.row;
      // Erased and rewritten since the prior session: that session withheld
      // it from its pages, so deliver it even when unchanged.
      const rewritten =
        sinceHorizon !== null &&
        !entry.row.deleted &&
        (!options.isVisible || options.isVisible(entry.row)) &&
        history.some(
          (h) =>
            h.row.deleted &&
            h.stream === entry.stream &&
            h.recordKey === entry.recordKey &&
            h.instance === entry.instance &&
            h.writtenAt > sinceHorizon &&
            h.writtenAt <= horizon,
        );
      const selected = selectSyncChange(
        entry.row,
        rewritten ? undefined : previous,
        options,
        options.references || !written
          ? references.selection(
              entry.row,
              rewritten ? undefined : previous,
              written,
            )
          : undefined,
      );
      if (selected) changed.push(selected);
    }

    // spec-core §8 "Stable sort": `(instance_id, key)` in the direction
    // `order` selects (RS item 21).
    const direction = options.order === "desc" ? -1 : 1;
    changed.sort((a, b) => direction * compareRecordIdentity(a, b));

    let rows = changed.slice(offset, offset + options.limit);
    const hasMore = offset + options.limit < changed.length;
    if (options.expireOnErasure) {
      // Erased after the horizon: not served on a later page, even if
      // rewritten (the next session delivers it). Dropped from the page, not
      // the session list, so offsets stay stable.
      rows = rows.filter(
        (row) =>
          row.deleted ||
          !history.some(
            (h) =>
              h.row.deleted &&
              h.writtenAt > horizon &&
              h.instance === row.instance &&
              h.stream === stream &&
              h.recordKey === row.recordKey,
          ),
      );
    }
    const data = rows.map((row) => references.serve(row));

    return {
      data,
      hasMore,
      nextCursor: hasMore
        ? encodeCursor({
            kind: "changes_since",
            stream,
            epoch: cursorEpoch(horizon, sinceHorizon),
            horizon,
            sinceHorizon,
            offset: offset + options.limit,
            orderKey: "code-point",
            order: options.order ?? "asc",
            ...references.pageState(),
          })
        : undefined,
      nextChangesSince: hasMore
        ? undefined
        : encodeCursor({
            kind: "changes_since",
            stream,
            epoch: cursorEpoch(horizon),
            horizon,
            sinceHorizon: null,
            offset: 0,
            ...references.checkpointState(),
          }),
    };
  }

  function listStreams(instanceIds: string[]): StreamListing[] {
    const byStream = new Map<
      string,
      { count: number; lastUpdated: string | null }
    >();
    for (const row of current.values()) {
      if (row.deleted) continue;
      if (!instanceIds.includes(row.instance)) continue;
      const entry = byStream.get(row.stream) ?? { count: 0, lastUpdated: null };
      entry.count += 1;
      const updated = row.emittedAt;
      if (
        !entry.lastUpdated ||
        timeSortKey(updated) > timeSortKey(entry.lastUpdated)
      ) {
        entry.lastUpdated = updated;
      }
      byStream.set(row.stream, entry);
    }
    return Array.from(byStream.entries()).map(([stream, v]) => ({
      stream,
      recordCount: v.count,
      lastUpdated: v.lastUpdated,
    }));
  }

  function findBlobReferences(blobId: string) {
    // Scanned on demand rather than maintained as a separate mutable index:
    // this store already holds every current row in memory, and a scan
    // avoids a second piece of state that could drift from `current` on
    // every ingest/delete. A record's blob reference lives at
    // `data.blob_ref.blob_id` per spec §4 "Binary data (blob_ref)". Every
    // matching non-deleted row is returned -- identical bytes can
    // legitimately be referenced by more than one record.
    const references = [];
    for (const row of current.values()) {
      if (row.deleted) continue;
      const blobRef = row.data.blob_ref as { blob_id?: unknown } | undefined;
      if (
        blobRef &&
        typeof blobRef === "object" &&
        blobRef.blob_id === blobId
      ) {
        references.push({
          instance: row.instance,
          stream: row.stream,
          recordKey: row.recordKey,
        });
      }
    }
    return references;
  }

  /** True only when the stored bytes actually hash/size-match `meta`. */
  function storedBytesVerify(meta: PdppBlobMeta): boolean {
    const bytes = blobBytes.get(meta.blobId);
    if (!bytes) return false;
    if (bytes.byteLength !== meta.sizeBytes) return false;
    return sha256Hex(bytes) === meta.sha256;
  }

  function storeBlobBytes(bytes: Uint8Array, mimeType: string): PdppBlobMeta {
    const blobId = blobIdForBytes(bytes);
    const existing = blobs.get(blobId);

    if (existing) {
      const sha256 = blobId.slice("sha256:".length);
      if (
        existing.mimeType !== mimeType ||
        existing.sha256 !== sha256 ||
        existing.sizeBytes !== bytes.byteLength
      ) {
        throw new BlobConflictError(blobId, existing);
      }
      if (!blobBytes.has(existing.blobId)) {
        // Metadata-only row (legacy/test fixture via putBlobMeta, or a prior
        // write that never got this far): complete it with real bytes now,
        // rather than reporting a false "already stored" no-op.
        blobBytes.set(blobId, bytes.slice());
        return existing;
      }
      if (!storedBytesVerify(existing)) {
        // Bytes are present but corrupt relative to their own metadata.
        // Reporting success here would hand back an existing-looking
        // success while the underlying content stays broken; refuse
        // instead of silently repairing or silently succeeding.
        throw new BlobConflictError(blobId, existing);
      }
      // Verified idempotent no-op: content and mimeType both match.
      return existing;
    }

    const sha256 = blobId.slice("sha256:".length);
    const meta: PdppBlobMeta = {
      blobId,
      mimeType,
      sizeBytes: bytes.byteLength,
      sha256,
    };
    // Bytes and metadata become visible together: no reader can observe one
    // without the other.
    blobBytes.set(blobId, bytes.slice());
    blobs.set(blobId, meta);
    return meta;
  }

  function getBlobBytes(blobId: string): Uint8Array<ArrayBuffer> | undefined {
    const meta = blobs.get(blobId);
    const bytes = blobBytes.get(blobId);
    if (!meta || !bytes) return undefined;
    if (bytes.byteLength !== meta.sizeBytes) return undefined;
    const actualHash = sha256Hex(bytes);
    if (actualHash !== meta.sha256) return undefined;
    return bytes.slice() as Uint8Array<ArrayBuffer>;
  }

  function getBlobRange(
    blobId: string,
    start: number,
    endInclusive: number,
  ): Uint8Array<ArrayBuffer> | undefined {
    const meta = blobs.get(blobId);
    const bytes = blobBytes.get(blobId);
    if (!meta || !bytes || bytes.byteLength !== meta.sizeBytes)
      return undefined;
    if (
      !Number.isSafeInteger(start) ||
      !Number.isSafeInteger(endInclusive) ||
      start < 0 ||
      endInclusive < start ||
      endInclusive >= bytes.byteLength
    )
      return undefined;
    return bytes.slice(start, endInclusive + 1) as Uint8Array<ArrayBuffer>;
  }

  return {
    snapshot: () =>
      structuredClone({
        epoch,
        writeClock,
        history,
        replacedStreams: [...replacedStreams.values()],
        blobs: [...blobs],
        blobBytes: [...blobBytes],
      }),
    replaceStream,
    hasStreamWrites: (instance, stream) =>
      writtenStreams.has(rowKey(instance, stream, "")),
    ingestBatch: (envelopes, semantics, key, binding, validate) =>
      ingestBatch(envelopes, semantics, key, binding, validate),
    getRecord,
    listRecords,
    deleteRecord,
    changesSince,
    listStreams,
    putBlobMeta: (meta: PdppBlobMeta) => blobs.set(meta.blobId, meta),
    getBlobMeta: (blobId: string) => blobs.get(blobId),
    storeBlobBytes,
    getBlobBytes,
    getBlobRange,
    findBlobReferences,
    close: () => {
      current.clear();
      history.length = 0;
      writtenStreams.clear();
      replacedStreams.clear();
      blobs.clear();
      blobBytes.clear();
    },
  };
}
