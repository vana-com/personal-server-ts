import type { PlanHead } from "../stream-sync/publish-plan.js";
import { PENDING_RUN } from "./publication-work.js";

/** What `standing` reads beside a stream's own columns (`STANDING_COLUMNS`). */
export type StandingRow = {
  readonly local_primary_key: string | null;
  readonly local_profile_key: string | null;
  readonly local_profile_version: string | null;
  readonly complete: number;
  readonly floor_version: string | null;
  readonly published_primary_key: string | null;
  readonly published_profile_key: string | null;
  readonly published_profile_version: string | null;
  readonly published_complete: number | null;
  /** 1 when the stream's own columns describe a run that will not publish. */
  readonly stale: number;
};

/** The published head's meta for `stream_state s`. */
export const STANDING_JOIN = `LEFT JOIN stream_versions v
  ON v.connection_id = s.connection_id AND v.stream = s.stream AND v.version = s.head_version`;

/**
 * Earlier builds accepted a run with a changed primary key at its end, which
 * wrote the key, the profile, `complete` and the version floor to the stream,
 * and then refused it at publish, which left them there. They stand only while
 * an accepted run waits to publish: with none waiting, a key that differs from
 * the published head's is such a leftover. The runs are looked up only when it
 * differs.
 */
export const STANDING_COLUMNS = `v.primary_key AS published_primary_key,
  v.profile_key AS published_profile_key,
  v.profile_version AS published_profile_version,
  v.complete AS published_complete,
  CASE
    WHEN v.primary_key IS NULL OR v.primary_key = s.primary_key THEN 0
    ELSE NOT EXISTS (SELECT 1 FROM runs r JOIN run_streams rs ON rs.run_id = r.run_id
      WHERE r.connection_id = s.connection_id AND rs.stream = s.stream AND ${PENDING_RUN})
  END AS stale`;

/**
 * The key, profile, `complete` and floor the next run of a stream meets: what
 * the runs waiting to publish leave, or, with none, what the log last said.
 * Judged by a refused run's leftovers, a changed key would look unchanged: the
 * run would be accepted at its end and refused at publish again.
 */
export function standing<T extends StandingRow>(row: T): T {
  if (row.stale !== 1) return row;
  return {
    ...row,
    local_primary_key: row.published_primary_key,
    local_profile_key: row.published_profile_key,
    local_profile_version: row.published_profile_version,
    complete: row.published_complete ?? 0,
    floor_version: row.published_profile_version ?? row.floor_version,
  };
}

/** What `planStreamStep` reads of one run stream and its local stream state. */
export type StreamPlanRow = {
  readonly primary_key: string | null;
  readonly profile_key: string | null;
  readonly profile_version: string | null;
  readonly local_primary_key: string;
  readonly local_profile_key: string | null;
  readonly local_profile_version: string | null;
  readonly complete: number;
  readonly head_version: number;
  readonly head_generation: number | null;
  readonly floor_version: string | null;
  readonly floor_o: number | null;
};

/**
 * The run's key and profile, and the local head the run meets. Run end and
 * batch admission both ask `planStreamStep` and must give it the same facts.
 */
export function planInputs(
  stream: StreamPlanRow,
  run: {
    readonly generation: number | null;
    readonly artifact_version: string;
  },
  connector: string,
): {
  readonly primaryKey: string[];
  readonly profile: { key: string; version: string };
  readonly head: PlanHead | null;
} {
  const primaryKey = JSON.parse(
    stream.primary_key ?? stream.local_primary_key,
  ) as string[];
  const profile = {
    key: stream.profile_key ?? connector,
    version: stream.profile_version ?? run.artifact_version,
  };
  const head: PlanHead | null =
    stream.head_version > 0 || stream.floor_o !== null
      ? {
          generation: stream.head_generation ?? run.generation,
          primaryKey: JSON.parse(stream.local_primary_key) as string[],
          profile: {
            key: stream.local_profile_key ?? connector,
            version:
              stream.local_profile_version ??
              stream.floor_version ??
              run.artifact_version,
          },
          complete: stream.complete === 1,
        }
      : null;
  return { primaryKey, profile, head };
}
