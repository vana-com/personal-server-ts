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
import { finalizedAtOrAbove, type LogErasurePorts } from "./log-erase.js";
import type { PublishResult } from "./publish.js";

export interface InterruptedPublication {
  readonly version: number;
  readonly generation: number;
  readonly dataHash: string;
  readonly watermark: number;
  readonly complete: boolean;
}

export type InterruptedPublicationOutcome = "published" | "purged";

export const INTERRUPTED_PUBLICATION_PENDING = `publication_attempt IS NOT NULL
  AND publication_attempt_outcome IS NULL`;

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
  historyPorts: () =>
    Pick<LogErasurePorts, "versions" | "finality"> | undefined,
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
    publication_attempt_outcome: InterruptedPublicationOutcome | null;
  }>(
    `SELECT r.connection_id, c.connector, c.ns, rs.stream,
            rs.publication_attempt, rs.publication_attempt_outcome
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
  const read = <T>(load: () => Promise<T>) =>
    abortable(signal, load).catch(() => null);
  let heads: Promise<Awaited<ReturnType<typeof readHeads>>> | undefined;
  async function readHeads() {
    const control = await read(() => deps.registry.read(connectionId, signal));
    const log = await read(() => deps.registry.read(scope, signal));
    return { control, log };
  }
  const history = new Map<number, ReturnType<typeof readHistory>>();
  async function readHistory(generation: number, mayHaveEnded: boolean) {
    const ports = historyPorts();
    if (!ports) return null;
    // Prove the old batch is fenced before reading history for its absence.
    // A visible head is provisional. Failed tombstones can restore the old
    // active row, so only a finalized tombstone can rule out a late write.
    const fence = mayHaveEnded
      ? await read(() =>
          ports.finality.tombstoneState(
            connectionId,
            String(generation),
            signal,
          ),
        )
      : null;
    const inventory = await read(() => ports.versions.list(scope, { signal }));
    return {
      finalized:
        fence !== null && finalizedAtOrAbove(fence.finalized, generation),
      inventory,
    };
  }
  async function settle(attempt: InterruptedPublication) {
    const { control, log } = await (heads ??= readHeads());
    const mayHaveEnded = !!(
      control?.found &&
      (control.version > attempt.generation ||
        control.deleted ||
        (control.dataHash === TOMBSTONE_DATA_HASH &&
          control.metadataHash === TOMBSTONE_METADATA_HASH))
    );
    const atOrAfter = !!(log?.found && log.version >= attempt.version);
    const matchesHead =
      log?.found &&
      log.version === attempt.version &&
      log.dataHash === attempt.dataHash;
    if (matchesHead && attempt.complete) return "published";
    if (!mayHaveEnded && !atOrAfter) return null;
    let reading = history.get(attempt.generation);
    if (!reading) {
      reading = readHistory(attempt.generation, mayHaveEnded);
      history.set(attempt.generation, reading);
    }
    const evidence = await reading;
    const landed =
      matchesHead ||
      evidence?.inventory?.versions.some(
        (row) =>
          !row.isTombstone &&
          row.expectedVersion === String(attempt.version) &&
          row.dataHash === attempt.dataHash,
      );
    if (landed && attempt.complete) return "published";
    return evidence?.finalized && (landed || evidence.inventory?.complete)
      ? "purged"
      : null;
  }
  const published: PublishResult[] = [];
  for (const row of rows) {
    const attempt = JSON.parse(
      row.publication_attempt,
    ) as InterruptedPublication;
    const settled = row.publication_attempt_outcome ?? (await settle(attempt));
    if (settled && row.publication_attempt_outcome === null)
      await deps.db.batch([
        {
          sql: `UPDATE run_streams SET publication_attempt_outcome=?${
            settled === "published"
              ? `,
          publication_state='published', published_version=?, published_generation=?,
          published_data_hash=?, published_watermark=?`
              : ""
          }
          WHERE run_id=? AND stream=? AND publication_attempt=?
            AND publication_attempt_outcome IS NULL`,
          params: [
            settled,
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
