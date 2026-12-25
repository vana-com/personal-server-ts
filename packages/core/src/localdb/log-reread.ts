// The read that settles a refused run's debt (`refused-run.ts`): every segment
// and snapshot part of the log this device already applied, merged once more.
//
// It writes only what the merge adds: rows, by stamp, filtered by the
// tombstones this device holds. The position, the refs and the stream heads
// stay as they are, so a read that stops half way leaves a device that can
// apply, collect and publish as before, and the next read starts over.

import {
  deriveKeyCheck,
  logScope,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { snapshotPartDeclaration } from "../stream-sync/log-metadata.js";
import { captureDeleteEpochs, fenceApply } from "./delete-epoch.js";
import type { LocalSyncDeps } from "./deps.js";
import { fetchSegment, fetchSnapshotPart } from "./log-apply.js";
import {
  applyInGroups,
  operationStatements,
  prepareOperations,
  type OperationBatch,
  type PassItem,
} from "./log-batch.js";
import { readLogState } from "./log-state.js";
import {
  MAX_READS,
  readDebt,
  settleLogRead,
  recordFailedRead,
  streamsWithHiddenDeletes,
} from "./refused-run.js";

type Connection = {
  readonly connector: string;
  readonly ns: string;
  readonly generation: number;
};

type Item = {
  readonly name: string;
  readonly bytes: number;
  readonly load: () => Promise<
    Pick<OperationBatch, "generation" | "streams" | "operations">
  >;
};

/**
 * Objects the last read of a connection could not get, in this process. Once
 * the read no longer holds back the publish, they are tried first, so a cycle
 * does not fetch the whole log again only to miss the same object.
 */
const missed = new WeakMap<object, Map<string, ReadonlySet<string>>>();

/**
 * Read the applied log again, if the connection owes that. Runs inside the
 * caller's connection-queue turn, before the publisher chooses what to send.
 *
 * An object that cannot be read does not stop the others: their rows merge by
 * key and need no order. The read is then repeated on the next publish, and
 * throws, so the cycle says why nothing was sent. After `MAX_READS` it holds
 * nothing back any more:
 * - an object that is gone or damaged will not come back. The debt ends. Rows
 *   still withdrawn stay readable, since nothing says what replaced them.
 * - storage that does not answer may. The debt stays, and the publish goes on.
 */
export async function rereadAppliedLog(
  held: LocalSyncDeps,
  connectionId: string,
  connection: Connection,
): Promise<void> {
  const debt = await readDebt(held.db, connectionId);
  if (debt === null) return;
  const epochs = await captureDeleteEpochs(held.db);
  const deps = fenceApply(
    held,
    connection.connector,
    epochs.get(connection.connector) ?? 0,
  );
  const scope = logScope(connection.connector, connection.ns);
  const context = {
    connector: connection.connector,
    ns: connection.ns,
    keyCheck: await deriveKeyCheck((m) => deps.keys.namespaceHmac(m)),
  };
  const local = await readLogState(deps, connectionId);

  const hidden = await streamsWithHiddenDeletes(deps.db, connectionId);
  // In such a stream only a key that has a row takes the log's: the record that
  // was hidden has none. Not only the rows still withdrawn: a read that stopped
  // half way may have put back an older row of the key, and the newer one is
  // still to come. The merge goes by stamp, so a newer local row stays.
  const present = new Set(
    hidden.size === 0
      ? []
      : (
          await deps.db.query<{ stream: string; pk_hash: string }>(
            `SELECT stream, pk_hash FROM records
              WHERE connection_id = ? AND stream IN (SELECT value FROM json_each(?))`,
            [connectionId, JSON.stringify([...hidden])],
          )
        ).map((row) => `${row.stream}|${row.pk_hash}`),
  );

  let read = 0;
  let unanswered = 0;
  let stopped = false;
  const failed = new Map<string, unknown>();
  const watched: LocalSyncDeps = {
    ...deps,
    blobs: {
      ...deps.blobs,
      get: async (key, signal) => {
        // Two objects asked for and none answered: storage is down, and
        // asking for every other one would only take longer.
        if (stopped) throw new Error("the log's storage did not answer");
        try {
          return await deps.blobs.get(key, signal);
        } catch (error) {
          unanswered += 1;
          if (read === 0 && unanswered > 1) stopped = true;
          throw error;
        }
      },
    },
  };
  const { snapshot } = local;
  const items: Item[] = [
    ...(snapshot?.parts ?? []).map((ref) => ({
      name: ref.dataHash,
      bytes: ref.bytes,
      load: async () => {
        const part = await fetchSnapshotPart(
          watched,
          scope,
          context,
          ref.dataHash,
          snapshot!.position,
          snapshotPartDeclaration(ref),
        );
        return { ...part, operations: part.entries };
      },
    })),
    ...local.refs.map((ref) => ({
      name: ref.dataHash,
      bytes: ref.bytes,
      load: async () =>
        (
          await fetchSegment(
            watched,
            scope,
            context,
            ref.dataHash,
            ref.position,
          )
        ).segment,
    })),
  ];
  const pass = (item: Item): PassItem => ({
    bytes: item.bytes,
    stage: async () => {
      const op = deps.newOp();
      try {
        const { generation, streams, operations } = await item.load();
        const prepared =
          generation === connection.generation
            ? (await prepareOperations(streams, operations)).filter(
                (one) =>
                  one.kind !== "upsert" ||
                  !hidden.has(one.stream) ||
                  present.has(`${one.stream}|${one.pkHash}`),
              )
            : [];
        read += 1;
        return {
          op,
          statements: operationStatements(connectionId, op, prepared),
        };
      } catch (error) {
        failed.set(item.name, error);
        return { op, statements: [] };
      }
    },
  });

  let byConnection = missed.get(held.db);
  if (!byConnection) missed.set(held.db, (byConnection = new Map()));
  const before = byConnection.get(connectionId);
  const last = debt.reads >= MAX_READS;
  const probes =
    last && before ? items.filter(({ name }) => before.has(name)) : [];
  if (probes.length > 0)
    await applyInGroups(deps, probes.map(pass), { firstAlone: false });
  if (failed.size === 0)
    await applyInGroups(
      deps,
      items.filter((item) => !probes.includes(item)).map(pass),
      { firstAlone: false },
    );

  if (failed.size === 0) {
    byConnection.delete(connectionId);
    await settleLogRead(deps, connectionId, { complete: true });
    return;
  }
  byConnection.set(connectionId, new Set(failed.keys()));
  const [error] = failed.values();
  const reads = await recordFailedRead(deps, connectionId, debt);
  const mayReturn = unanswered > 0 || read === 0;
  deps.logger.warn(
    {
      connectionId,
      objects: items.length,
      unread: failed.size,
      reads,
      error: String(error),
    },
    "stream sync: the log could not be read again after a refused import",
  );
  if (reads < MAX_READS) throw error;
  if (!mayReturn) {
    byConnection.delete(connectionId);
    await settleLogRead(deps, connectionId, { complete: false });
  }
}
