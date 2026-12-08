import type {
  DeclarationWitnessCheck,
  DeclarationWitnessFailure,
} from "../storage/pdpp-records/declaration-witness.js";
import { createLinkedRecordQuery } from "./connection-link.js";
import type { SqlReader } from "./driver.js";
import { connectionsOf } from "./read-selection.js";

export interface LocalStreamWitnessResult {
  verdict: "pass" | "fail" | "partial";
  /** Records the walk validated, including the failing one. */
  checked: number;
  /**
   * Records this database holds for the stream under the connectors, counted
   * without the reader's filters. A pass that checked none of them proves
   * nothing, so the caller must refuse it.
   */
  storeRows: number;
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
 * Each connection is read through `createLinkedRecordQuery`, the reader that
 * owner views and grants use, so the walk follows whatever that reader
 * resolves (control state, pending deletes, generation) instead of the raw
 * `records` table. Records stream one page at a time.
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
  const storeRows = await countStoreRows(db, connectors, stream);
  let checked = 0;
  for (const connector of connectors) {
    for (const connection of await connectionsOf({ db }, connector)) {
      const id = connection.connection_id;
      const query = createLinkedRecordQuery(db, (instance, name) =>
        instance === id && name === stream
          ? { connector, namespace: connection.ns }
          : null,
      );
      for await (const record of query.streamRecords(id, stream)) {
        if (checked % DEADLINE_STRIDE === 0 && expired())
          return { verdict: "partial", checked, storeRows };
        checked += 1;
        const failure = witness.check(
          record.recordKey,
          JSON.parse(record.body),
        );
        if (failure)
          return {
            verdict: "fail",
            checked,
            storeRows,
            failure,
            connectionId: id,
          };
      }
    }
  }
  return expired()
    ? { verdict: "partial", checked, storeRows }
    : { verdict: "pass", checked, storeRows };
}

/** Every stored record of the stream under the connectors, except deleted connections'. */
async function countStoreRows(
  db: SqlReader,
  connectors: readonly string[],
  stream: string,
): Promise<number> {
  if (connectors.length === 0) return 0;
  const [row] = await db.query<{ rows: number }>(
    `SELECT COUNT(*) AS rows FROM records r
       JOIN connections c ON c.connection_id = r.connection_id
      WHERE r.stream = ? AND c.control_state <> 'deleted'
        AND c.connector IN (${connectors.map(() => "?").join(",")})`,
    [stream, ...connectors],
  );
  return Number(row?.rows ?? 0);
}
