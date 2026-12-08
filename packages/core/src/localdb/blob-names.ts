import type { SqlStatement } from "./driver.js";

/**
 * The blob ids a record body names: every JSON string value that is a sha256
 * hex (64 lowercase hex) or `sha256:` followed by one, returned without the
 * prefix. Keys and substrings do not count. The local database must run on
 * SQLite 3.22 (no JSON functions), so the body is read here, in code.
 */
export function blobNamesIn(body: string): string[] {
  const names = new Set<string>();
  const pending: unknown[] = [JSON.parse(body)];
  while (pending.length > 0) {
    const value = pending.pop();
    if (typeof value === "string") {
      const id = value.startsWith("sha256:") ? value.slice(7) : value;
      if (/^[0-9a-f]{64}$/.test(id)) names.add(id);
    } else if (value !== null && typeof value === "object") {
      for (const child of Object.values(value)) pending.push(child);
    }
  }
  return [...names];
}

/**
 * Statements that replace the staged-row names of one `run_rows` key. A delete
 * row passes `body: null`: it clears the key's earlier names (a replaced row
 * fires no delete trigger) and names nothing itself.
 */
export function stageBlobNames(
  runId: string,
  stream: string,
  pkHash: string,
  body: string | null,
): SqlStatement[] {
  const guard = `EXISTS (SELECT 1 FROM run_rows WHERE run_id = ? AND stream = ? AND pk_hash = ? AND body = ?)`;
  return [
    {
      sql: "DELETE FROM run_blob_names WHERE run_id = ? AND stream = ? AND pk_hash = ?",
      params: [runId, stream, pkHash],
    },
    ...(body === null ? [] : blobNamesIn(body)).map((id) => ({
      sql: `INSERT OR IGNORE INTO run_blob_names(run_id, stream, pk_hash, blob_id)
        SELECT ?, ?, ?, ? WHERE ${guard}`,
      params: [runId, stream, pkHash, id, runId, stream, pkHash, body],
    })),
  ];
}
