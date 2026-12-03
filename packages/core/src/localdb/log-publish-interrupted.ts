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
import { PENDING_RUN } from "./publication-work.js";
import type { PublishResult } from "./publish.js";
import { readPublicationStatus } from "./run-receipts.js";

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
    const versions = evidence?.inventory?.versions.filter(
      (row) => !row.isTombstone,
    );
    const version = String(attempt.version);
    const landed =
      matchesHead ||
      versions?.some(
        (row) =>
          row.expectedVersion === version && row.dataHash === attempt.dataHash,
      );
    if (landed && attempt.complete) return "published";
    if (evidence?.finalized && (landed || evidence.inventory?.complete))
      return "purged";
    // A signed, complete inventory can also settle an attempt on a live
    // connection. An occupied slot rules out a late write. If the matching
    // batch only covered part of the run, normal publication can send the rest.
    if (
      evidence?.inventory?.complete &&
      !mayHaveEnded &&
      versions?.some(
        (row) => BigInt(row.expectedVersion) >= BigInt(attempt.version),
      )
    )
      return "superseded";
    return null;
  }
  const outcomes: {
    stream: string;
    outcome: InterruptedPublicationOutcome | "pending";
  }[] = [];
  for (const row of rows) {
    const attempt = JSON.parse(
      row.publication_attempt,
    ) as InterruptedPublication;
    const settled = row.publication_attempt_outcome ?? (await settle(attempt));
    if (settled && row.publication_attempt_outcome === null) {
      const match = `WHERE run_id=? AND stream=? AND publication_attempt=?
        AND publication_attempt_outcome IS NULL`;
      const target = [runId, row.stream, row.publication_attempt];
      await deps.db.batch([
        ...(settled === "published"
          ? [
              {
                sql: `UPDATE run_streams SET
                publication_state=CASE WHEN publication_state='pending' THEN 'published' ELSE publication_state END,
                published_version=?, published_generation=?, published_data_hash=?, published_watermark=?
                ${match} AND (published_version IS NULL OR published_version < ?)`,
                params: [
                  attempt.version,
                  attempt.generation,
                  attempt.dataHash,
                  attempt.watermark,
                  ...target,
                  attempt.version,
                ],
              },
            ]
          : []),
        settled === "superseded"
          ? {
              sql: `UPDATE run_streams SET publication_attempt=NULL ${match}`,
              params: target,
            }
          : {
              sql: `UPDATE run_streams SET publication_attempt_outcome=? ${match}`,
              params: [settled, ...target],
            },
      ]);
    }
    if (settled !== "superseded")
      outcomes.push({ stream: row.stream, outcome: settled ?? "pending" });
  }
  if (!outcomes.length) return undefined;
  if (!outcomes.some(({ outcome }) => outcome === "pending")) {
    const [remaining] = await deps.db.query(
      `SELECT 1 FROM run_streams rs JOIN runs r USING (run_id)
       WHERE r.run_id=? AND rs.publication_attempt IS NULL AND ${PENDING_RUN} LIMIT 1`,
      [runId],
    );
    if (remaining) return undefined;
  }
  const status = outcomes.some(({ outcome }) => outcome === "published")
    ? await readPublicationStatus(deps.db, runId)
    : undefined;
  const published: PublishResult[] = outcomes.map(({ stream, outcome }) => {
    const receipt =
      outcome === "published"
        ? status?.streams.find(({ name }) => name === stream)?.publication
        : undefined;
    return {
      stream,
      outcome,
      watermark: receipt?.watermark ?? null,
      ...(receipt && {
        publication: {
          connectionId,
          connector,
          ns,
          stream,
          head: {
            version: receipt.version,
            generation: receipt.generation,
            dataHash: receipt.dataHash,
          },
          watermark: receipt.watermark,
          runIds: [runId],
        },
      }),
    };
  });
  return { connectionId, published, error: null };
}
