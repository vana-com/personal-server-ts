import type { EndResponse } from "../stream-sync/intake.js";

type Answer = Omit<EndResponse, "stuck">;

/**
 * The answer of `end` when `refused` streams stored nothing: they are not
 * covered, kept or proven. Unlike an old connector, which the answer names with
 * `updateRequired`, a run that has to read a stream whole first looks like any
 * unfinished one, so a host that runs it again gets the whole read from `begin`.
 */
export function withoutRefused(
  answer: Answer,
  refused: ReadonlySet<string>,
): Answer {
  const rest = (names: readonly string[]) =>
    names.filter((name) => !refused.has(name));
  const covered = rest(answer.coveredStreams);
  const kept = rest(answer.keptStreams ?? []);
  if (
    covered.length === answer.coveredStreams.length &&
    kept.length === (answer.keptStreams?.length ?? 0)
  )
    return answer;
  const { keptStreams: _kept, ...others } = answer;
  const nothing = covered.length === 0 && kept.length === 0;
  return {
    ...others,
    outcome: nothing ? "failed" : "partial",
    result: nothing ? "no_checkpoint" : answer.result,
    unconfirmed: nothing,
    coveredStreams: covered,
    ...(kept.length > 0 ? { keptStreams: kept } : {}),
    provenFullStreams: rest(answer.provenFullStreams),
    ...(answer.streamStatus && {
      streamStatus: Object.fromEntries(
        Object.entries(answer.streamStatus).map(([name, status]) => [
          name,
          refused.has(name) ? ("held" as const) : status,
        ]),
      ),
    }),
  };
}
