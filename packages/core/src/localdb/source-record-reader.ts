import { localAcceptedRevision } from "./log-accepted-read.js";
import {
  acceptedRecordMode,
  LOCAL_REPLICATION_VISIBLE_HEADS,
} from "./local-heads.js";
import {
  controlScope,
  parseScope,
} from "@opendatalabs/personal-server-ts-stream-sync";
import type { ReadLinkedRecords } from "../api/pdpp-records-list.js";
import { CursorExpiredError } from "../storage/pdpp-records/portable.js";
import type { StreamScopeResolver } from "../stream-sync-read/scope-resolution.js";
import { pinStream, readMark } from "./complete-read.js";
import { createLinkedRecordQuery } from "./connection-link.js";
import type { LocalSyncDeps } from "./deps.js";
import { readerOf } from "./driver.js";
import { readableId } from "./log-cutover-state.js";
import { createGrantHistory } from "./query.js";
import { complete, connectionsOf, loadStreams } from "./read-selection.js";

/** A complete canonical stream attributable to a single verified source. */
export async function sourceRecordReader(
  deps: LocalSyncDeps,
  scopes: () => StreamScopeResolver,
  input: {
    sourceId: string;
    instance: string;
    stream: string;
    primaryKey: readonly string[];
    connector?: string;
  },
): Promise<ReadLinkedRecords | undefined> {
  const { sourceId, instance, stream } = input;
  const db = readerOf(deps.db);
  const finalized = deps.replication !== undefined;
  const verified = (connector: string) => {
    const ids = scopes().sourceIdsForStream(connector, stream);
    return ids.length === 1 && ids[0] === sourceId;
  };
  const primaryKey = JSON.stringify(input.primaryKey);
  async function held(connector: string) {
    if (!verified(connector)) return undefined;
    const legacyId = controlScope(connector, "");
    const id = await readableId(db, legacyId);
    const switched = id !== legacyId;
    const mode =
      finalized || (switched && deps.cutover)
        ? await acceptedRecordMode(db, id, stream)
        : switched;
    if (mode) {
      const scope = parseScope(id);
      if (scope?.kind !== "control") return undefined;
      const heads =
        mode === "local"
          ? LOCAL_REPLICATION_VISIBLE_HEADS
          : mode === "accepted"
            ? "log_accepted_heads"
            : "log_final_heads";
      const [head] = await db.query<{
        generation: number;
        position: number;
        observed_at: number;
      }>(
        `SELECT h.generation,h.position,h.observed_at FROM ${heads} h
          JOIN connections c ON c.connection_id=h.connection_id AND c.generation=h.generation
          WHERE h.connection_id=? AND h.stream=? AND h.primary_key=? AND h.complete=1
            AND c.control_state='active' AND c.deleted_at IS NULL
            AND NOT EXISTS (SELECT 1 FROM delete_intents d WHERE d.connector=c.connector)`,
        [id, stream, primaryKey],
      );
      return (
        head && {
          connector,
          id,
          mode,
          namespace: scope.ns,
          generation: head.generation,
          version: head.position,
          observedAt: head.observed_at,
        }
      );
    }
    const [connections, streams] = await Promise.all([
      connectionsOf({ db }, connector),
      loadStreams({ db }, id, true),
    ]);
    const connection = connections.find((entry) => entry.connection_id === id);
    const head = streams.find((entry) => entry.stream === stream);
    if (
      !connection ||
      !head ||
      head.partial ||
      !complete(head, connection) ||
      head.primary_key !== primaryKey
    )
      return undefined;
    return {
      connector,
      id,
      mode,
      namespace: "",
      generation: connection.generation,
      version: head.head_version,
      observedAt: head.observed_at ?? 0,
    };
  }

  // A bound method is exact. The default Lite registration represents one
  // source account and can use any verified sibling collector of that stream.
  const candidates =
    input.connector === undefined
      ? scopes().connectorNames()
      : [input.connector];
  const [selected] = (await Promise.all(candidates.map(held)))
    .filter((entry) => entry !== undefined)
    .sort(
      (a, b) =>
        b.observedAt - a.observedAt || a.connector.localeCompare(b.connector),
    );
  if (!selected) return undefined;

  const link = (id: string, name: string) =>
    id === instance && name === stream && verified(selected.connector)
      ? { connector: selected.connector, namespace: "" }
      : null;
  const reader = {
    recordQuery: createLinkedRecordQuery(
      db,
      (id, name) => {
        const resolved = link(id, name);
        return resolved && { ...resolved, namespace: selected.namespace };
      },
      selected.mode,
      selected.mode === "accepted" || selected.mode === "local"
        ? (id) => localAcceptedRevision(deps, [id])
        : undefined,
    ),
    recordHistory: createGrantHistory(
      db,
      link,
      selected.mode,
      finalized || deps.cutover
        ? (ids) => localAcceptedRevision(deps, ids)
        : undefined,
    ),
  };
  // Apply can change rows in multiple commits before installing a new head.
  // Pin the change mark and head together under the queue. Check both after
  // the read so a long grant scan leaves the connection free to publish.
  return async (read) => {
    const { before, epoch } = await deps.queue.run(
      selected.id,
      "end",
      async () => {
        const epoch = await pinStream(deps.db, selected.id, stream);
        return { before: await held(selected.connector), epoch };
      },
    );
    if (!before) throw new CursorExpiredError();
    if (before.mode !== selected.mode) throw new CursorExpiredError();
    if (before.id !== selected.id)
      throw new CursorExpiredError("lifetime-switched");
    const revision =
      selected.mode === "accepted" || selected.mode === "local"
        ? await localAcceptedRevision(deps, [selected.id])
        : undefined;
    const result = await read(reader);
    if (
      revision !== undefined &&
      (await localAcceptedRevision(deps, [selected.id])) !== revision
    )
      throw new CursorExpiredError();
    const after = await held(selected.connector);
    const mark = await readMark(deps.db, selected.id, stream);
    if (after && after.id !== before.id)
      throw new CursorExpiredError("lifetime-switched");
    if (
      after?.mode !== before.mode ||
      after?.generation !== before.generation ||
      after.version !== before.version ||
      mark.epoch !== epoch
    )
      throw new CursorExpiredError();
    return result;
  };
}
