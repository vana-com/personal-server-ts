import type {
  DeclarationWitnessCheck,
  DeclarationWitnessFailure,
} from "../storage/pdpp-records/declaration-witness.js";
import { createLinkedRecordQuery } from "./connection-link.js";
import type { SqlReader } from "./driver.js";
import { connectionsOf, type Connection } from "./read-selection.js";

export interface LocalStreamWitnessResult {
  verdict: "pass" | "fail" | "partial";
  /** Records the walk validated, including the failing one. */
  checked: number;
  /**
   * Records a reader is served for the stream under the connectors: rows of
   * every connection the walk reads (`active`, no pending delete). A complete
   * walk checks exactly these.
   */
  storeRows: number;
  /**
   * Records held by connections that are neither readable nor deleted
   * (`absent`, `foreign`). The walk cannot read them, so a pass proves
   * nothing about them and the caller must refuse it.
   */
  unreadRows: number;
  failure?: DeclarationWitnessFailure;
  /** The connection that held the failing record, only on fail. */
  connectionId?: string;
}

/** Read and validate the time budget once per this many records. */
const DEADLINE_STRIDE = 100;

/**
 * Validate every record of `stream` that a reader of the stream-sync database
 * would be served under `connectors`, for a declaration upgrade.
 *
 * Each readable connection is read through `createLinkedRecordQuery`, the
 * reader that owner views and grants use, so the walk follows whatever that
 * reader resolves (generation, successors) instead of the raw `records`
 * table. Records stream one page at a time. Connections are classified by
 * `effectiveControl` (a pending delete reads as `deleted`): `active` ones are
 * walked and counted in `storeRows`; `deleted` ones are skipped; any other
 * state's rows are reported as `unreadRows`.
 *
 * The database is not a snapshot here: the caller must keep it quiescent (no
 * running server) from the start of the walk through the upgrade decision.
 */
export async function witnessLocalStream(
  db: SqlReader,
  input: {
    readonly connectors: readonly string[];
    readonly stream: string;
    readonly witness: DeclarationWitnessCheck;
    /** True once the caller's time budget is spent. */
    readonly expired: () => boolean;
  },
): Promise<LocalStreamWitnessResult> {
  const { stream, witness, expired } = input;
  const connectors = [...new Set(input.connectors)].sort();
  const readable: Connection[] = [];
  let storeRows = 0;
  let unreadRows = 0;
  for (const connector of connectors) {
    for (const connection of await connectionsOf({ db }, connector)) {
      if (connection.control_state === "deleted") continue;
      const rows = await countRows(db, connection.connection_id, stream);
      if (connection.control_state === "active") {
        readable.push(connection);
        storeRows += rows;
      } else {
        unreadRows += rows;
      }
    }
  }
  const counts = { storeRows, unreadRows };
  let checked = 0;
  for (const connection of readable) {
    const id = connection.connection_id;
    const query = createLinkedRecordQuery(db, (instance, name) =>
      instance === id && name === stream
        ? { connector: connection.connector, namespace: connection.ns }
        : null,
    );
    for await (const record of query.streamRecords(id, stream)) {
      if (checked % DEADLINE_STRIDE === 0 && expired())
        return { verdict: "partial", checked, ...counts };
      checked += 1;
      const failure = witness.check(record.recordKey, JSON.parse(record.body));
      if (failure)
        return {
          verdict: "fail",
          checked,
          ...counts,
          failure,
          connectionId: id,
        };
    }
  }
  return expired()
    ? { verdict: "partial", checked, ...counts }
    : { verdict: "pass", checked, ...counts };
}

async function countRows(
  db: SqlReader,
  connectionId: string,
  stream: string,
): Promise<number> {
  const [row] = await db.query<{ rows: number }>(
    "SELECT COUNT(*) AS rows FROM records WHERE connection_id = ? AND stream = ?",
    [connectionId, stream],
  );
  return Number(row?.rows ?? 0);
}
