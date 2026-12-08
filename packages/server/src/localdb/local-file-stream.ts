import {
  readState,
  type SqlReader,
} from "@opendatalabs/personal-server-ts-core/localdb";

/** The stream whose head file (`head_blob`) an owner fetches by id. */
export async function findLocalFileStream(db: SqlReader, id: string) {
  const [row] = await db.query<{
    connection_id: string;
    connector: string;
    ns: string;
    stream: string;
  }>(
    `SELECT s.connection_id, c.connector, c.ns, s.stream FROM stream_state s
       JOIN connections c ON c.connection_id = s.connection_id
       WHERE s.head_blob = ? AND ${readState("c")} = 'active'
         AND c.deleted_at IS NULL AND s.head_generation = c.generation
         AND s.head_version > s.last_delete_version`,
    [id],
  );
  return row ?? null;
}
