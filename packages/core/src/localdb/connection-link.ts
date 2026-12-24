import { CursorExpiredError } from "../storage/pdpp-records/types.js";
import { controlScope } from "@opendatalabs/personal-server-ts-stream-sync";
import { isReadRetired, readableId } from "./log-cutover-state.js";
import type { SqlReader } from "./driver.js";
import {
  createCutoverRecordQuery,
  createRecordQuery,
  type RecordQuery,
  type ConnectionRecordReadMode,
} from "./query.js";
import { effectiveControl } from "./read-selection.js";

/** Host authority for one registered PDPP connection and declared stream.
 * Null means unknown, deleted or unresolved; the database never infers a link.
 */
export type ConnectionLink = (
  instance: string,
  stream: string,
) => {
  readonly connector: string;
  readonly namespace: string;
} | null;

function linkedTarget(
  db: SqlReader,
  link: ConnectionLink,
  viewRevision?: (connectionId: string) => Promise<string>,
) {
  const target = async (instance: string, stream: string) => {
    const resolved = link(instance, stream);
    if (!resolved || typeof resolved.namespace !== "string") return null;
    const id = await readableId(
      db,
      controlScope(resolved.connector, resolved.namespace),
    );
    if (await isReadRetired(db, id)) return null;
    const rows = await db.query<{ generation: number }>(
      `SELECT generation FROM connections WHERE connection_id=? AND ${effectiveControl("connections")}='active'`,
      [id],
    );
    return rows.length > 0
      ? {
          id,
          generation: rows[0]!.generation,
          revision: await viewRevision?.(id),
        }
      : null;
  };
  const valid = async (
    target: { id: string; generation: number; revision?: string },
    instance: string,
    stream: string,
  ) => {
    const [state] = await db.query<{
      generation: number;
      control_state: string;
    }>(
      `SELECT generation, ${effectiveControl("connections")} AS control_state FROM connections WHERE connection_id=?`,
      [target.id],
    );
    const current = link(instance, stream);
    return (
      state?.control_state === "active" &&
      !(await isReadRetired(db, target.id)) &&
      state.generation === target.generation &&
      current !== null &&
      (await readableId(
        db,
        controlScope(current.connector, current.namespace),
      )) === target.id &&
      (!viewRevision || (await viewRevision(target.id)) === target.revision)
    );
  };
  return { target, valid };
}

function linkedGetRecord<T>(
  { target, valid }: ReturnType<typeof linkedTarget>,
  getRecord: (
    input: Parameters<RecordQuery["getRecord"]>[0],
  ) => Promise<T | null>,
) {
  return async (
    input: Parameters<RecordQuery["getRecord"]>[0],
  ): Promise<T | null> => {
    const selected = await target(input.connectionId, input.stream);
    if (!selected) return null;
    const row = await getRecord({ ...input, connectionId: selected.id });
    return (await valid(selected, input.connectionId, input.stream))
      ? row
      : null;
  };
}

export function linkRecordGetter<T>(
  db: SqlReader,
  link: ConnectionLink,
  getRecord: (
    input: Parameters<RecordQuery["getRecord"]>[0],
  ) => Promise<T | null>,
) {
  return linkedGetRecord(linkedTarget(db, link), getRecord);
}

/** Apply the host's consent identity before querying the owner's current generation. */
export function createLinkedRecordQuery(
  db: SqlReader,
  link: ConnectionLink,
  finalized: ConnectionRecordReadMode = false,
  viewRevision?: (connectionId: string) => Promise<string>,
): RecordQuery {
  const query =
    typeof finalized === "function"
      ? createCutoverRecordQuery(db, finalized)
      : createRecordQuery(db, finalized);
  const permanent =
    typeof finalized === "function"
      ? createCutoverRecordQuery(
          db,
          async (id, stream) => !!(await finalized(id, stream)),
        )
      : finalized === "accepted" || finalized === "local"
        ? createRecordQuery(db, true)
        : query;
  const linked = linkedTarget(db, link, viewRevision);
  const { target, valid } = linked;
  return {
    async listRecords(input) {
      // A read that fails the link, or loses it while reading, states an empty
      // stream: no rows and, when asked, a total of zero.
      const none = {
        records: [],
        nextCursor: null,
        ...(input.withTotal && { total: 0 }),
      };
      const selected = await target(input.connectionId, input.stream);
      if (!selected) return none;
      let cursor = input.cursor;
      if (cursor && viewRevision) {
        let parsed: unknown;
        try {
          parsed = JSON.parse(cursor);
        } catch {
          throw new CursorExpiredError();
        }
        if (
          !Array.isArray(parsed) ||
          parsed.length !== 2 ||
          parsed[0] !== selected.revision ||
          typeof parsed[1] !== "string"
        )
          throw new CursorExpiredError();
        cursor = parsed[1];
      }
      const page = await query.listRecords({
        ...input,
        cursor,
        connectionId: selected.id,
      });
      if (!(await valid(selected, input.connectionId, input.stream))) {
        if (viewRevision) throw new CursorExpiredError();
        return none;
      }
      return viewRevision && page.nextCursor
        ? {
            ...page,
            nextCursor: JSON.stringify([selected.revision, page.nextCursor]),
          }
        : page;
    },
    getRecord: linkedGetRecord(linked, query.getRecord),
    async changesSince(input) {
      const selected = await target(input.connectionId, input.stream);
      if (!selected) return "gone";
      const page = await permanent.changesSince({
        ...input,
        connectionId: selected.id,
      });
      return (await valid(selected, input.connectionId, input.stream))
        ? page
        : "gone";
    },
    async *streamRecords(instance, stream) {
      const selected = await target(instance, stream);
      if (!selected) return;
      for await (const row of query.streamRecords(selected.id, stream)) {
        if (!(await valid(selected, instance, stream))) return;
        yield row;
      }
    },
  };
}
