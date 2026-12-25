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
  /** 1 when the stream's own key is not the published one. */
  readonly leftover_key: number;
  /** 1 when, besides, no run waits that could have raised the floor. */
  readonly leftover_floor: number;
};

/** The published head's meta for `stream_state s`. */
export const STANDING_JOIN = `LEFT JOIN stream_versions v
  ON v.connection_id = s.connection_id AND v.stream = s.stream AND v.version = s.head_version`;

/**
 * Earlier builds accepted a run with a changed primary key at its end, which
 * wrote the key, the profile, `complete` and the version floor to the stream,
 * and then refused it at publish, which left them there. This build accepts no
 * such run, so a key that differs from the published head's is always such a
 * leftover, also while that build's run still waits to publish. The floor is
 * one only when no run waits. The runs are looked up only when the key differs.
 */
export const STANDING_COLUMNS = `v.primary_key AS published_primary_key,
  v.profile_key AS published_profile_key,
  v.profile_version AS published_profile_version,
  v.complete AS published_complete,
  COALESCE(v.primary_key <> s.primary_key, 0) AS leftover_key,
  CASE
    WHEN v.primary_key IS NULL OR v.primary_key = s.primary_key THEN 0
    ELSE NOT EXISTS (SELECT 1 FROM runs r JOIN run_streams rs ON rs.run_id = r.run_id
      WHERE r.connection_id = s.connection_id AND rs.stream = s.stream AND ${PENDING_RUN})
  END AS leftover_floor`;

/**
 * The key, profile, `complete` and floor the next run of a stream meets: the
 * stream's own, or what the log last said where those are leftovers. Judged by a
 * refused run's leftovers, a changed key would look unchanged: the run would be
 * accepted at its end and refused at publish again.
 */
export function standing<T extends StandingRow>(row: T): T {
  if (row.leftover_key !== 1) return row;
  return {
    ...row,
    local_primary_key: row.published_primary_key,
    local_profile_key: row.published_profile_key,
    local_profile_version: row.published_profile_version,
    complete: row.published_complete ?? 0,
    floor_version:
      row.leftover_floor === 1
        ? (row.published_profile_version ?? row.floor_version)
        : row.floor_version,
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
