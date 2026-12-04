import { controlScope } from "@opendatalabs/personal-server-ts-stream-sync";
import type { ReadLinkedRecords } from "../api/pdpp-records-list.js";
import { CursorExpiredError } from "../storage/pdpp-records/portable.js";
import type { StreamScopeResolver } from "../stream-sync-read/scope-resolution.js";
import { pinStream, readMark } from "./complete-read.js";
import { createLinkedRecordQuery } from "./connection-link.js";
import type { LocalSyncDeps } from "./deps.js";
import { readerOf } from "./driver.js";
import { createGrantHistory } from "./query.js";
import { complete, connectionsOf, loadStreams } from "./read-selection.js";

/** A complete canonical stream attributable to a single verified source. */
export async function sourceRecordReader(
  deps: Pick<LocalSyncDeps, "db" | "queue">,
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
  const verified = (connector: string) => {
    const ids = scopes().sourceIdsForStream(connector, stream);
    return ids.length === 1 && ids[0] === sourceId;
  };
  const primaryKey = JSON.stringify(input.primaryKey);
  async function held(connector: string) {
    if (!verified(connector)) return undefined;
    const id = controlScope(connector, "");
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
    recordQuery: createLinkedRecordQuery(db, link),
    recordHistory: createGrantHistory(db, link),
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
    const result = await read(reader);
    const after = await held(selected.connector);
    const mark = await readMark(deps.db, selected.id, stream);
    if (
      after?.generation !== before.generation ||
      after.version !== before.version ||
      mark.epoch !== epoch
    )
      throw new CursorExpiredError();
    return result;
  };
}
