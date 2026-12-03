// A delete can outlive the publisher that dropped its connection to the
// registry. Keep only the submitted identity and its run coverage, so a
// retry can check history without reading deleted objects or posting again.
import { logScope } from "@opendatalabs/personal-server-ts-stream-sync";
import {
  TOMBSTONE_DATA_HASH,
  TOMBSTONE_METADATA_HASH,
} from "../sync/tombstone.js";
import { abortable } from "../replication/coordinator.js";
import type { SqlReader } from "./driver.js";
import type { LocalSyncDeps } from "./deps.js";
import type { LogVersionLister } from "./log-erase.js";
import type { PublishResult } from "./publish.js";

export interface InterruptedPublication {
  readonly version: number;
  readonly generation: number;
  readonly dataHash: string;
  readonly watermark: number;
  readonly complete: boolean;
  readonly settled: "published" | "purged" | null;
}

export const INTERRUPTED_PUBLICATION_PENDING = `publication_attempt IS NOT NULL
  AND json_extract(publication_attempt, '$.settled') IS NULL`;

export async function pendingInterruptedRuns(
  db: SqlReader,
  connections?: readonly string[],
): Promise<string[]> {
  const rows = await db.query<{ run_id: string; connection_id: string }>(
    `SELECT DISTINCT rs.run_id, r.connection_id FROM run_streams rs
      JOIN runs r USING (run_id) WHERE ${INTERRUPTED_PUBLICATION_PENDING}`,
  );
  const allowed = connections?.length ? new Set(connections) : undefined;
  return rows
    .filter(({ connection_id }) => !allowed || allowed.has(connection_id))
    .map(({ run_id }) => run_id);
}

export async function resolveInterruptedPublication(
  deps: LocalSyncDeps,
  runId: string,
  versions: () => LogVersionLister | undefined,
  signal: AbortSignal,
): Promise<
  { connectionId: string; published: PublishResult[]; error: null } | undefined
> {
  const rows = await deps.db.query<{
    connection_id: string;
    connector: string;
    ns: string;
    stream: string;
    publication_attempt: string;
  }>(
    `SELECT r.connection_id, c.connector, c.ns, rs.stream, rs.publication_attempt
      FROM runs r JOIN run_streams rs USING (run_id)
      JOIN connections c ON c.connection_id=r.connection_id
      WHERE r.run_id=? AND r.state='ended' AND rs.publication_attempt IS NOT NULL
      ORDER BY rs.stream`,
    [runId],
  );
  const first = rows[0];
  if (!first) return undefined;
  const { connection_id: connectionId, connector, ns } = first;
  const scope = logScope(connector, ns);
  // Check the control fence BEFORE the log. An absent log without that
  // fence says nothing about a request that can still reach the registry.
  let heads: Promise<Awaited<ReturnType<typeof readHeads>> | null> | undefined;
  let history:
    | Promise<Awaited<ReturnType<LogVersionLister["list"]>> | null | undefined>
    | undefined;
  async function readHeads() {
    const control = await read(() => deps.registry.read(connectionId, signal));
    if (!control) return null;
    return {
      control,
      log: await read(() => deps.registry.read(scope, signal)),
    };
  }
  const read = <T>(load: () => Promise<T>) =>
    abortable(signal, load).catch(() => null);
  async function settle(attempt: InterruptedPublication) {
    const observed = await (heads ??= readHeads());
    if (!observed) return null;
    const { control, log } = observed;
    const ended =
      control.found &&
      (control.version > attempt.generation ||
        control.deleted ||
        (control.dataHash === TOMBSTONE_DATA_HASH &&
          control.metadataHash === TOMBSTONE_METADATA_HASH));
    let landed =
      log?.found &&
      log.version === attempt.version &&
      log.dataHash === attempt.dataHash;
    if (!landed) {
      if (!ended) return null;
      // A head can lag even after the control fence is visible. Prove
      // absence with the signed inventory, which keeps prior versions
      // after the log is tombstoned.
      const inventory = await (history ??= read(async () =>
        versions()?.list(scope, { signal }),
      ));
      landed = inventory?.versions.some(
        (row) =>
          !row.isTombstone &&
          row.expectedVersion === String(attempt.version) &&
          row.dataHash === attempt.dataHash,
      );
      if (!landed && !inventory?.complete) return null;
    }
    if (landed && attempt.complete) return "published";
    return ended ? "purged" : null;
  }
  const published: PublishResult[] = [];
  for (const row of rows) {
    const attempt = JSON.parse(
      row.publication_attempt,
    ) as InterruptedPublication;
    const settled = attempt.settled ?? (await settle(attempt));
    if (settled && !attempt.settled)
      await deps.db.batch([
        {
          sql: `UPDATE run_streams SET publication_attempt=?${
            settled === "published"
              ? `,
          publication_state='published', published_version=?, published_generation=?,
          published_data_hash=?, published_watermark=?`
              : ""
          }
          WHERE run_id=? AND stream=? AND publication_attempt=?`,
          params: [
            JSON.stringify({ ...attempt, settled }),
            ...(settled === "published"
              ? [
                  attempt.version,
                  attempt.generation,
                  attempt.dataHash,
                  attempt.watermark,
                ]
              : []),
            runId,
            row.stream,
            row.publication_attempt,
          ],
        },
      ]);
    published.push({
      stream: row.stream,
      outcome: settled ?? "pending",
      watermark: settled === "published" ? attempt.watermark : null,
      ...(settled === "published" && {
        publication: {
          connectionId,
          connector,
          ns,
          stream: row.stream,
          head: {
            version: attempt.version,
            generation: attempt.generation,
            dataHash: attempt.dataHash,
          },
          watermark: attempt.watermark,
          runIds: [runId],
        },
      }),
    });
  }
  return { connectionId, published, error: null };
}
