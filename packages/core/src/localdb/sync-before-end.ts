import {
  deriveKeyCheck,
  logScope,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { compareConnectorVersions } from "../stream-sync/publish-plan.js";
import type { LocalSyncDeps } from "./deps.js";
import { applyConnection } from "./device-apply.js";
import { fetchWireSegment } from "./log-apply.js";
import { OWNER_DELETE_RUN } from "./publication-work.js";
import { readLogState } from "./log-state.js";

/** How long a run's end waits to learn whether the log refuses the run. */
const LOOK_MS = 3_000;

/**
 * Before a run's end is decided: if another device has since saved one of its
 * streams with a newer connector version, apply that log first. `end` judges
 * the run by the highest version this device knows of the stream. A full
 * collection starts without reading the registry (`collectionBasis`), and any
 * run can collect for minutes, so without this the run could be accepted here,
 * reported as saved, and refused by the publish that follows.
 *
 * It only looks for that one fact. Anything else another device wrote is met
 * at publish, as before: applying it here would move the basis the run's
 * replace was read from.
 *
 * A record delete of the person is refused by no version, so it does not look.
 *
 * Best effort. A registry or storage that does not answer in time leaves the
 * end as it was: the run is stored as it is offline, and the publish decides
 * it (`unwrite.ts`).
 */
export async function syncBeforeEnd(
  deps: LocalSyncDeps,
  runId: string,
  lookMs = LOOK_MS,
): Promise<void> {
  const giveUp = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const [connection] = await deps.db.query<{
      id: string;
      connector: string;
      ns: string;
      generation: number;
    }>(
      `SELECT c.connection_id AS id, c.connector, c.ns, c.generation FROM runs r
         JOIN connections c ON c.connection_id = r.connection_id
        WHERE r.run_id = ? AND r.state = 'collecting' AND r.admitting = 0
          AND NOT ${OWNER_DELETE_RUN}`,
      [runId],
    );
    if (!connection) return;
    const refused = await Promise.race([
      newerVersionSaved(deps, runId, connection, giveUp.signal),
      new Promise<false>((resolve) => {
        timer = setTimeout(() => {
          giveUp.abort();
          resolve(false);
        }, lookMs);
      }),
    ]);
    if (refused) await applyConnection(deps, connection.id);
  } catch (error) {
    deps.logger.info(
      { runId, error: String(error) },
      "stream sync: the log could not be read before a run's end; its publish decides the run",
    );
  } finally {
    clearTimeout(timer);
  }
}

/** Whether a segment this device has not applied saved a stream of the run with a newer version. */
async function newerVersionSaved(
  deps: LocalSyncDeps,
  runId: string,
  connection: {
    readonly id: string;
    readonly connector: string;
    readonly ns: string;
    readonly generation: number;
  },
  signal: AbortSignal,
): Promise<boolean> {
  const scope = logScope(connection.connector, connection.ns);
  const head = await deps.registry.read(scope);
  if (!head.found) return false;
  const { position } = await readLogState(deps, connection.id);
  if (head.version <= position) return false;
  const versions = new Map(
    (
      await deps.db.query<{ stream: string; version: string }>(
        `SELECT rs.stream, COALESCE(rs.profile_version, r.artifact_version) AS version
           FROM run_streams rs JOIN runs r ON r.run_id = rs.run_id WHERE r.run_id = ?`,
        [runId],
      )
    ).map((row) => [row.stream, row.version]),
  );
  const context = {
    connector: connection.connector,
    ns: connection.ns,
    keyCheck: await deriveKeyCheck((m) => deps.keys.namespaceHmac(m)),
  };
  const read = async (ref: { dataHash: string; position: number }) =>
    (
      await fetchWireSegment(
        deps,
        scope,
        context,
        ref.dataHash,
        ref.position,
        undefined,
        signal,
      )
    ).segment;
  // The newest segment names the ones before it. Newest first, one at a time:
  // the publish reads the same objects, and one newer version answers.
  const newest = await read({
    dataHash: head.dataHash,
    position: head.version,
  });
  if (newest.generation !== connection.generation) return false;
  const older = newest.refs.filter((ref) => ref.position > position).reverse();
  for (let segment = newest; ; segment = await read(older.shift()!)) {
    for (const { stream, profile } of segment.streams) {
      const mine = versions.get(stream);
      if (
        mine !== undefined &&
        compareConnectorVersions(mine, profile.version) === "lower"
      )
        return true;
    }
    if (older.length === 0 || signal.aborted) return false;
  }
}
