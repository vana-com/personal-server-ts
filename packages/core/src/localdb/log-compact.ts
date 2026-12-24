import { hasDeleteIntent } from "./source-delete-admission.js";
import {
  streamLogRunStamps,
  streamLogRunStampsDigest,
  assertStreamLogDeclaration,
} from "../stream-sync/log-metadata.js";
// Compaction of the stream-sync log (stream-sync/src/log.ts, "Compaction").
//
// Mandatory folds stay in the writer's queue turn. Maintenance prepares optional
// folds after publication, and the next ordinary append can carry one if its
// lineage still matches. The append's existing head and control conditions
// decide whether the snapshot installs, with no separate registry write.
//
// The fold comes from the LOG (the previous snapshot's parts and the segments
// after it), never from this device's database. The database holds state the
// log does not (streams published before the log began, local observations),
// so it is not the fold of the prefix.
//
// What a snapshot cannot drop: tombstones. A reader behind the snapshot may
// hold the record a tombstone deletes, and the registry does not know which
// positions readers hold. Nothing in the existing state proves that no reader
// is behind a given deletion, so every tombstone is kept. The log's size is
// therefore bounded by live keys plus deleted keys, not by live keys alone.
//
// Old segments and parts are not deleted from storage here: a reader mid-way
// through the old lineage may still fetch them. Collecting them is a later
// slice.

import {
  DEFAULT_PART_TARGET_BYTES,
  formatForOperations,
  keyPieceName,
  keyPiecesOf,
  primaryKeyValues,
  type LogKey,
  compactionRequired,
  createPartitioner,
  denseCompactionCandidate,
  digestSnapshotPart,
  encodeSnapshotPart,
  shouldCompact,
  snapshotPartBlobName,
  type CompactionInputs,
  type LogEntry,
  type SnapshotPointer,
  type SnapshotPartRef,
  type WireSegment,
  type WireSnapshotPart,
} from "@opendatalabs/personal-server-ts-stream-sync";
import type { LocalSyncDeps } from "./deps.js";
import { rootConnectionQueue } from "./slot.js";
import { onLogSuperseded } from "./log-superseded.js";
import { keccakOf } from "../stream-sync/crypto-port.js";
import { ciphertextReference } from "../stream-sync/ciphertext-reference.js";
import {
  fetchWireSegment,
  fetchWireSnapshotPart,
  readLogState,
  type LogState,
} from "./log-apply.js";
import {
  canonicalBodyHash,
  putBodiesOutOfLine,
  resolveBodies,
} from "./log-bodies.js";
import { connectionKeyPieces, spillLogKeys } from "./log-key-piece-writer.js";
import { logKeyReader, resolveFoldKey } from "./log-key-pieces.js";
import { openFoldWorkspace } from "./log-fold-workspace.js";
import { openSpool, type Spool, type SpooledObject } from "./log-spool.js";
import { connectionLifetime } from "./purge.js";
import { holdMemory } from "./transfer-memory.js";
import { readPartsAhead } from "./part-readahead.js";

export interface CompactionPlan {
  /** What the next segment's `snapshot` is. Its position is the next `base`. */
  readonly snapshot: SnapshotPointer;
  /**
   * Objects to upload before the segment, by blob name: the parts, and the
   * pieces of the out-of-line bodies they name that are not in storage yet.
   * They are in the spool the caller gave, not in memory.
   */
  readonly objects: readonly SpooledObject[];
}

interface CompactionInput {
  readonly connectionId: string;
  readonly connector: string;
  readonly ns: string;
  readonly generation: number;
  readonly keyCheck: string;
  readonly scope: string;
  readonly log: LogState;
}

type FoldedCost = NonNullable<CompactionInputs["folded"]>;

interface CapturedFold {
  readonly input: CompactionInput;
  readonly lifetime: object;
  readonly cost: CompactionInputs;
}

interface PreparedFold {
  readonly captured: CapturedFold;
  readonly plan: CompactionPlan;
  readonly spool: Spool;
}

class CompactionYielded extends Error {}

interface Maintenance {
  readonly pending: Map<string, CapturedFold>;
  readonly prepared: Map<string, PreparedFold>;
  readonly rejected: Map<
    string,
    {
      lifetime: object;
      base: number;
      count: number;
      hash: string;
      folded: FoldedCost;
    }
  >;
  active?: {
    readonly captured: CapturedFold;
    readonly controller: AbortController;
  };
  running?: Promise<void>;
  closed: boolean;
}
// Apply wraps its driver for timing and evidence checks. The root queue
// identifies the same open vault through those wrappers and inline turns.
const maintenanceByQueue = new WeakMap<LocalSyncDeps["queue"], Maintenance>();

function maintenanceOf(deps: LocalSyncDeps): Maintenance {
  const queue = rootConnectionQueue(deps.queue);
  let state = maintenanceByQueue.get(queue);
  if (!state) {
    state = {
      pending: new Map(),
      prepared: new Map(),
      rejected: new Map(),
      closed: false,
    };
    maintenanceByQueue.set(queue, state);
    onLogSuperseded(queue, invalidateCompaction);
  }
  return state;
}

function legacySnapshot(log: LogState): boolean {
  return (
    log.snapshot?.parts.some((part) => part.maxRunStamp === undefined) ?? false
  );
}

// Limit the history read by one optional maintenance job to eight ordinary
// parts. Bulk tails can exceed this before a measured fold could pay off. The
// hard head limit still forces a fold regardless of the byte budget.
const OPTIONAL_FOLD_BYTES = 8 * DEFAULT_PART_TARGET_BYTES;

/** Called when another head or an ended lifetime supersedes captured work. */
export async function invalidateCompaction(
  deps: Pick<LocalSyncDeps, "queue" | "logger">,
  id: string,
): Promise<void> {
  const state = maintenanceByQueue.get(rootConnectionQueue(deps.queue));
  if (!state) return;
  if (state.active?.captured.input.connectionId === id)
    state.active.controller.abort();
  state.pending.delete(id);
  const ready = state.prepared.get(id);
  if (ready) {
    state.prepared.delete(id);
    await ready.spool.discard().catch((error: unknown) => {
      deps.logger.warn(
        { connectionId: id, error: String(error) },
        "stream sync: compaction scratch cleanup failed",
      );
    });
  }
}

/** Durable delete admission ends optional work for every namespace of the connector. */
export async function invalidateConnectorCompactions(
  deps: LocalSyncDeps,
  connector: string,
): Promise<void> {
  const state = maintenanceByQueue.get(rootConnectionQueue(deps.queue));
  if (!state) return;
  const ids = new Set<string>();
  for (const { input } of state.pending.values())
    if (input.connector === connector) ids.add(input.connectionId);
  for (const {
    captured: { input },
  } of state.prepared.values())
    if (input.connector === connector) ids.add(input.connectionId);
  const active = state.active?.captured.input;
  if (active?.connector === connector) ids.add(active.connectionId);
  await Promise.all([...ids].map((id) => invalidateCompaction(deps, id)));
}

/** Note the final, locally acknowledged head of an ordinary publication. */
export function captureCompaction(
  deps: LocalSyncDeps,
  input: CompactionInput,
): void {
  const state = maintenanceOf(deps);
  if (state.closed) return;
  const { connectionId, log } = input;
  state.pending.delete(connectionId);
  if (log.refs.length === 0 || legacySnapshot(log)) return;
  const cost = {
    tailSegments: log.refs.length,
    tailBytes: log.refs.reduce((sum, ref) => sum + ref.bytes, 0),
    snapshotBytes:
      log.snapshot?.parts.reduce((sum, part) => sum + part.bytes, 0) ?? 0,
    partTargetBytes: deps.partTargetBytes ?? DEFAULT_PART_TARGET_BYTES,
  };
  if (cost.snapshotBytes + cost.tailBytes > OPTIONAL_FOLD_BYTES) return;
  const lifetime = connectionLifetime(deps.db, connectionId);
  if (!shouldCompact(cost)) {
    if (
      !denseCompactionCandidate(cost) ||
      !shouldCompact({ ...cost, folded: { bytes: 0, parts: 1 } })
    )
      return;
    // Keep using a rejected prefix's own measured cost while the same tail
    // grows. After restart only a newly committed head can enqueue work.
    const prior = state.rejected.get(connectionId);
    if (
      prior?.lifetime === lifetime &&
      prior.base === log.base &&
      log.refs[prior.count - 1]?.dataHash === prior.hash &&
      !shouldCompact({ ...cost, folded: prior.folded })
    )
      return;
  }
  state.pending.set(connectionId, { input, lifetime, cost });
}

function sameHead(a: LogState, b: LogState): boolean {
  // The verified head digest commits to its refs and snapshot.
  return (
    a.position === b.position &&
    a.base === b.base &&
    a.refs.at(-1)?.dataHash === b.refs.at(-1)?.dataHash
  );
}

/** Take a ready fold in the writer's slot, or perform only required work. */
export async function planCompaction(
  deps: LocalSyncDeps,
  input: CompactionInput,
  spool: Spool,
): Promise<(CompactionPlan & { discard?: () => Promise<void> }) | null> {
  const { connectionId, log } = input;
  const prepared = maintenanceByQueue.get(
    rootConnectionQueue(deps.queue),
  )?.prepared;
  const ready = prepared?.get(connectionId);
  if (prepared && ready) {
    prepared.delete(connectionId);
    if (
      ready.captured.lifetime === connectionLifetime(deps.db, connectionId) &&
      ready.captured.input.generation === input.generation &&
      ready.captured.input.keyCheck === input.keyCheck &&
      sameHead(ready.captured.input.log, log)
    )
      return { ...ready.plan, discard: ready.spool.discard };
    await ready.spool.discard();
  }
  return legacySnapshot(log) ||
    (log.refs.length > 0 &&
      compactionRequired(
        log.refs.length,
        log.snapshot?.parts.length,
        deps.replication?.custody !== undefined,
      ))
    ? compactLog(deps, input, spool)
    : null;
}

/**
 * Prepare one captured fold in the existing maintenance phase, outside the
 * connection slot. A fold does not submit a registry write. Files read here are immutable,
 * and only an ordinary append can install the result.
 */
export async function maintainCompactions(
  deps: LocalSyncDeps,
  shouldYield: () => boolean,
): Promise<void> {
  const state = maintenanceByQueue.get(rootConnectionQueue(deps.queue));
  if (!state || state.closed || state.running || shouldYield()) return;
  // One connection per pass. Insertion order lets other connections take
  // their turn if a fold yields and is put back.
  const next = state.pending.entries().next().value;
  if (!next) return;
  const [id, captured] = next;
  state.pending.delete(id);
  const controller = new AbortController();
  state.active = { captured, controller };
  state.running = prepareCompaction(
    deps,
    state,
    captured,
    shouldYield,
    controller.signal,
  ).catch((error: unknown) => {
    if (controller.signal.aborted) return;
    deps.logger.warn(
      { connectionId: id, error: String(error) },
      "stream sync: compaction maintenance failed",
    );
  });
  try {
    await state.running;
  } finally {
    delete state.running;
    delete state.active;
  }
}

async function prepareCompaction(
  deps: LocalSyncDeps,
  state: Maintenance,
  captured: CapturedFold,
  shouldYield: () => boolean,
  signal: AbortSignal,
): Promise<void> {
  const { input, lifetime, cost } = captured;
  const { connectionId: id } = input;
  const current = async () => {
    const [connection] = await deps.db.query<{
      generation: number;
      control_state: string;
    }>(
      "SELECT generation, control_state FROM connections WHERE connection_id = ?",
      [id],
    );
    return (
      connection?.control_state === "active" &&
      connection.generation === input.generation &&
      sameHead(input.log, await readLogState(deps, id)) &&
      !(await hasDeleteIntent(deps, input.connector)) &&
      lifetime === connectionLifetime(deps.db, id)
    );
  };
  if (!(await current()) || signal.aborted) return;
  const checkpoint = async () => {
    // A device can start intake, another publish or delete between fold units.
    // Give the host a turn even when its SQL driver resolves in microtasks.
    await new Promise<void>((resolve) => setTimeout(resolve, 0));
    signal.throwIfAborted();
    if (
      state.closed ||
      shouldYield() ||
      state.pending.has(id) ||
      lifetime !== connectionLifetime(deps.db, id)
    )
      throw new CompactionYielded();
  };
  const spool = openSpool(deps.db, id);
  let retained = false;
  try {
    const result = await compactLogInternal(deps, input, spool, {
      cost,
      checkpoint,
      signal,
    });
    if (!(await current()) || signal.aborted) return;
    if ("folded" in result) {
      state.rejected.set(id, {
        lifetime,
        base: input.log.base,
        count: input.log.refs.length,
        hash: input.log.refs.at(-1)!.dataHash,
        folded: result.folded,
      });
    } else if (
      !state.prepared.has(id) &&
      !compactionRequired(
        0,
        result.snapshot.parts.length,
        deps.replication?.custody !== undefined,
      )
    ) {
      state.prepared.set(id, { captured, plan: result, spool });
      state.rejected.delete(id);
      retained = true;
    }
  } catch (error) {
    if (!(error instanceof CompactionYielded)) throw error;
    if (
      !signal.aborted &&
      !state.closed &&
      !state.pending.has(id) &&
      lifetime === connectionLifetime(deps.db, id)
    )
      state.pending.set(id, captured);
  } finally {
    if (!retained) await spool.discard();
  }
}

export async function closeCompactionMaintenance(
  deps: LocalSyncDeps,
): Promise<void> {
  const state = maintenanceOf(deps);
  state.closed = true;
  state.active?.controller.abort();
  await state.running;
  for (const ready of state.prepared.values()) await ready.spool.discard();
  state.prepared.clear();
  state.pending.clear();
  state.rejected.clear();
}

interface SeedFold {
  readonly ns: string;
  readonly scope: string;
  readonly inventoryAttachments: (
    entries: readonly LogEntry[],
  ) => Promise<void>;
}

/**
 * Fold the log up to its position into snapshot parts, whether or not the
 * cost model asks for it. Memory does not grow with the log: the history
 * passes through a disk workspace a segment or part at a time (read ahead
 * within the store's byte budget), and the winners come back in key order a
 * page at a time into parts that go to the spool as each is cut.
 *
 * A body the fold carries forward stays out of line and is not fetched: its
 * pieces are in storage and the part names them. (A fold that read every
 * body, including the ones a later upsert replaced, held each of them at once.)
 * What this gives up is a check at compaction time that those pieces exist:
 * a reader checks them when it applies the record, as it does for the
 * segment that first named them.
 */
export async function compactLog(
  deps: LocalSyncDeps,
  input: CompactionInput,
  spool: Spool,
  seed?: SeedFold,
): Promise<CompactionPlan> {
  const result = await compactLogInternal(deps, input, spool, undefined, seed);
  if ("folded" in result)
    throw new Error("compaction: unexpected rejected probe");
  return result;
}

async function compactLogInternal(
  deps: LocalSyncDeps,
  input: CompactionInput,
  spool: Spool,
  maintenance?: {
    readonly cost: CompactionInputs;
    readonly checkpoint: () => Promise<void>;
    readonly signal: AbortSignal;
  },
  seed?: SeedFold,
): Promise<CompactionPlan | { folded: FoldedCost }> {
  const { log } = input;
  const output = seed
    ? { ns: seed.ns, scope: seed.scope, generation: 1, position: 0 }
    : {
        ns: input.ns,
        scope: input.scope,
        generation: input.generation,
        position: log.position,
      };
  const previous = log.snapshot?.parts ?? [];
  const target = deps.partTargetBytes ?? DEFAULT_PART_TARGET_BYTES;
  const context = {
    connector: input.connector,
    ns: input.ns,
    keyCheck: input.keyCheck,
  };
  type Source =
    | { readonly part: (typeof previous)[number]; readonly bytes: number }
    | { readonly ref: (typeof log.refs)[number]; readonly bytes: number };
  const sources: Source[] = [
    ...previous.map((part) => ({ part, bytes: part.bytes })),
    ...[...log.refs]
      .sort((a, b) => a.position - b.position)
      .map((ref) => ({ ref, bytes: ref.bytes })),
  ];
  const workspace = await openFoldWorkspace(
    deps.db,
    input.connectionId,
    (body) => canonicalBodyHash(deps, input.scope, body, maintenance?.signal),
  );
  const newKeyPieces = new Set<string>();
  const retainedKeyPieces = new Set<string>();
  const spoolKeyPiece = async (name: string, cipher: Uint8Array) => {
    if (spool.get(name)) return;
    await spool.add(name, cipher);
    newKeyPieces.add(name);
  };
  try {
    const fetchSource = async (source: Source) =>
      "part" in source
        ? fetchWireSnapshotPart(
            deps,
            input.scope,
            context,
            source.part,
            log.snapshot!.position,
            maintenance?.signal,
          )
        : (
            await fetchWireSegment(
              deps,
              input.scope,
              context,
              source.ref.dataHash,
              source.ref.position,
              undefined,
              maintenance?.signal,
            )
          ).segment;
    const addSource = async (
      source: Source,
      fetched: WireSnapshotPart | WireSegment,
    ) => {
      if ("part" in source) {
        const part = fetched as WireSnapshotPart;
        await workspace.addPart({
          ...part,
          entries: seed
            ? part.entries
            : await spillLogKeys(
                deps,
                input.scope,
                part.entries,
                spoolKeyPiece,
              ),
        });
      } else {
        const segment = fetched as WireSegment;
        await workspace.addSegment({
          ...segment,
          operations: seed
            ? segment.operations
            : await spillLogKeys(
                deps,
                input.scope,
                segment.operations,
                spoolKeyPiece,
              ),
        });
      }
    };
    if (maintenance) {
      // Leave the foreground a transfer slot between reads. Required folds
      // retain their existing read-ahead and its byte budget.
      for (const source of sources) {
        await maintenance.checkpoint();
        const hold = await holdMemory(
          deps.blobs,
          2 * source.bytes,
          source.bytes,
          maintenance.signal,
        );
        try {
          await maintenance.checkpoint();
          const fetched = await fetchSource(source);
          if (fetched.generation !== input.generation)
            throw new Error("compaction: source belongs to another generation");
          await maintenance.checkpoint();
          await addSource(source, fetched);
        } finally {
          hold();
        }
      }
    } else {
      const reader = readPartsAhead(deps.blobs, sources, fetchSource);
      try {
        for (const [index, source] of sources.entries()) {
          const fetched = await reader.load(source, index);
          if (seed && fetched.generation !== input.generation)
            throw new Error("seed: source belongs to another generation");
          await addSource(source, fetched);
          reader.committed(index);
        }
      } finally {
        reader.close();
      }
    }
    let plannedCounts: number[] | undefined;
    if (maintenance && !shouldCompact(maintenance.cost)) {
      plannedCounts = [];
      const measure = createPartitioner(
        workspace.streams(),
        {
          connector: input.connector,
          ns: input.ns,
          generation: input.generation,
          keyCheck: input.keyCheck,
          position: log.position,
        },
        target,
      );
      let bytes = 0,
        parts = 0,
        bodyPieces = 0,
        bodyBytes = 0;
      const count = (part: WireSnapshotPart) => {
        // Declaration fields have fixed encoded widths, independent of their values.
        bytes += encodeSnapshotPart({
          ...part,
          metadata: {
            v: 2,
            scope: input.scope,
            collectedAt: "2000-01-01T00:00:00.000Z",
            maxRunStamp: streamLogRunStamps(part.entries).at(-1) ?? 0,
            runStampsDigest: `0x${"0".repeat(64)}`,
          },
        }).length;
        parts++;
        plannedCounts!.push(part.entries.length);
      };
      for await (const page of workspace.pages()) {
        await maintenance.checkpoint();
        const out = await putBodiesOutOfLine(deps, input.scope, page, target);
        bodyPieces += out.pieces.length;
        bodyBytes += out.pieces.reduce(
          (sum, piece) => sum + piece.cipher.length,
          0,
        );
        for (const entry of out.ops) {
          const closed = measure.push(entry);
          if (closed) count(closed);
        }
      }
      count(measure.finish());
      const folded = { bytes, parts, bodyPieces, bodyBytes };
      if (!shouldCompact({ ...maintenance.cost, folded })) return { folded };
    }
    const partitioner = createPartitioner(
      workspace.streams(),
      {
        connector: input.connector,
        ns: output.ns,
        generation: output.generation,
        keyCheck: input.keyCheck,
        position: output.position,
      },
      target,
    );
    const pointer: SnapshotPartRef[] = [];
    const seal = async (part: WireSnapshotPart) => {
      for (const entry of part.entries)
        for (const ref of keyPiecesOf(entry))
          for (const [hash] of ref.pieces)
            retainedKeyPieces.add(keyPieceName(hash));
      const metadata = {
        v: 2 as const,
        scope: output.scope,
        collectedAt: new Date(await deps.stampClock.waitUntil()).toISOString(),
        maxRunStamp: streamLogRunStamps(part.entries).at(-1) ?? 0,
        runStampsDigest: streamLogRunStampsDigest(
          streamLogRunStamps(part.entries),
          deps.streamCrypto,
        ),
      };
      assertStreamLogDeclaration(
        metadata,
        output.scope,
        part.entries,
        0,
        deps.streamCrypto,
      );
      const clear = encodeSnapshotPart({ ...part, metadata });
      const { dataHash } = await digestSnapshotPart(
        keccakOf(deps.streamCrypto),
        clear,
      );
      const cipher = await deps.keys.encryptPart(output.scope, clear);
      const custody = deps.replication?.custody
        ? ciphertextReference(cipher)
        : undefined;
      pointer.push({
        dataHash,
        bytes: clear.length,
        maxRunStamp: metadata.maxRunStamp,
        runStampsDigest: metadata.runStampsDigest,
        ...(custody && { custody }),
      });
      await spool.add(
        custody?.cipherSha256.slice(2) ?? snapshotPartBlobName(dataHash),
        cipher,
      );
    };
    let plannedIndex = 0;
    let plannedEntries: WireSnapshotPart["entries"][number][] = [];
    const sealPlanned = async () => {
      await seal({
        format: formatForOperations(plannedEntries, workspace.streams()),
        connector: input.connector,
        ns: output.ns,
        generation: output.generation,
        keyCheck: input.keyCheck,
        position: output.position,
        index: plannedIndex++,
        streams: workspace.streams(),
        entries: plannedEntries,
      });
      plannedEntries = [];
    };
    const streams = workspace.streams();
    const seedKeys = seed && connectionKeyPieces(deps, output.scope);
    const readLegacyKey = logKeyReader(
      seed ? { ...deps, replication: undefined } : deps,
      input.scope,
      streams,
    );
    const primaryKeys = new Map(
      streams.map((meta) => [meta.stream, meta.primaryKey]),
    );
    const spoolBodies = async (
      entries: readonly WireSnapshotPart["entries"][number][],
      force = false,
    ) => {
      const result = await putBodiesOutOfLine(
        deps,
        output.scope,
        entries,
        target,
        force,
      );
      for (const piece of result.pieces)
        await spool.add(piece.name, piece.cipher);
      return result.ops;
    };
    async function* snapshotEntries(page: WireSnapshotPart["entries"]) {
      if (!seed) {
        yield* await spoolBodies(page);
        return;
      }
      // A compact locator can name a large body or key. Resolve and reseal
      // just one record at a time, under the successor's scope.
      for (const source of page) {
        const entry = await resolveFoldKey(readLegacyKey, source);
        const resolved = await resolveBodies(deps, input.scope, [entry]);
        await seed.inventoryAttachments(resolved);
        const row = resolved[0]!;
        const key =
          seedKeys && row.kind === "upsert"
            ? (primaryKeyValues(
                row.value,
                primaryKeys.get(row.stream)!,
              ) as LogKey)
            : undefined;
        const keyRef =
          key && seedKeys && seedKeys.needsPieces(key)
            ? await seedKeys.write(key, spoolKeyPiece)
            : undefined;
        const outputEntries = await spoolBodies(resolved, !!keyRef);
        for (const operation of await spillLogKeys(
          deps,
          output.scope,
          outputEntries,
          spoolKeyPiece,
        ))
          yield keyRef && operation.kind === "upsert-ref"
            ? { ...operation, keyRef }
            : operation;
      }
    }
    for await (const page of workspace.pages()) {
      if (maintenance) await maintenance.checkpoint();
      for await (const entry of snapshotEntries(page)) {
        if (plannedCounts) {
          plannedEntries.push(entry);
          if (plannedEntries.length === plannedCounts[plannedIndex])
            await sealPlanned();
        } else {
          const closed = partitioner.push(entry);
          if (closed) await seal(closed);
        }
      }
    }
    if (plannedCounts) {
      if (plannedCounts[plannedIndex] === 0) await sealPlanned();
      if (plannedIndex !== plannedCounts.length || plannedEntries.length !== 0)
        throw new Error("compaction: folded partition plan changed");
    } else await seal(partitioner.finish());
    for (const name of newKeyPieces)
      if (!retainedKeyPieces.has(name)) await spool.forget(name);
    return {
      snapshot: { position: output.position, parts: pointer },
      objects: spool.objects(),
    };
  } finally {
    await workspace.close();
  }
}
