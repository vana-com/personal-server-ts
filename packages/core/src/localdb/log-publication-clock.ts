import type { LocalSyncDeps } from "./deps.js";

/** A response sample, not elapsed device time, releases a definitive refusal. */
export async function publicationClockReady(
  deps: LocalSyncDeps,
  connectionId: string,
): Promise<boolean> {
  const [hold] = await deps.db.query<{ not_before: number }>(
    "SELECT h.not_before FROM publication_clock_holds h JOIN connections c USING(connection_id) WHERE h.connection_id=? AND h.generation=c.generation",
    [connectionId],
  );
  if (!hold) return true;
  // Network contact and waiting never hold a database transaction.
  if ((deps.stampClock.lastSample() ?? -1) < hold.not_before) {
    if (deps.registry.refreshStampClock)
      await deps.registry.refreshStampClock();
    else await deps.registry.read(`${connectionId}.~log`);
  }
  if ((deps.stampClock.lastSample() ?? -1) < hold.not_before) return false;
  await deps.db.batch([
    {
      sql: "DELETE FROM publication_clock_holds WHERE connection_id=? AND not_before<=?",
      params: [connectionId, deps.stampClock.lastSample()!],
    },
  ]);
  return true;
}

/** Preserve run/projection data; persist only when this lifetime still exists. */
export async function holdPublicationClock(
  deps: LocalSyncDeps,
  connectionId: string,
  generation: number,
  maxRunStamp: number,
  registryTimeMs: number | null,
): Promise<void> {
  if (registryTimeMs !== null) deps.stampClock.refresh(registryTimeMs);
  const notBefore = maxRunStamp;
  await deps.db.batch([
    {
      sql: "INSERT OR REPLACE INTO publication_clock_holds(connection_id,generation,not_before) SELECT ?,?,MAX(?,COALESCE((SELECT not_before FROM publication_clock_holds WHERE connection_id=? AND generation=?),0)) FROM connections WHERE connection_id=? AND generation=?",
      params: [
        connectionId,
        generation,
        notBefore,
        connectionId,
        generation,
        connectionId,
        generation,
      ],
    },
  ]);
}
