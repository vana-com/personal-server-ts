import { canonicalJson } from "@opendatalabs/personal-server-ts-stream-sync";
import { certifiedFailedStreams } from "./normalize-raw-end.js";
import { validateRawEnd, type RawEndError, type RawEndV1 } from "./raw-end.js";

/**
 * What the last import on this device said about a stream whose head is not
 * proven complete. For labels only. `complete` still decides which reads are
 * served, which rows a run may delete and which cursors move.
 *
 * - `missed`: the run failed, was interrupted, skipped the stream, or
 *   reported items it did not read. When a failed run names the streams that
 *   failed, another stream it counted as read to the end is not a miss.
 * - `no_miss_reported`: the run finished and reported nothing left unread. The
 *   stream may still hold less than the source has (a capped window), so this
 *   is not a claim that the collection is complete.
 * - `not_recorded`: no run of this device collected the stream. Its records
 *   came from another device, and the log carries no such evidence.
 */
export type CollectionResult = "missed" | "no_miss_reported" | "not_recorded";

/**
 * Collection runtimes report a record they kept although one of its values is
 * new to them as a SKIP_RESULT with this reason. Nothing was left out.
 */
const KEPT_RECORD_REASON = "shape_check_unmodeled_value";

function isMiss(error: RawEndError): boolean {
  // A recovered gap says that work left out earlier has now been done.
  if (error.kind === "detail_gap_recovered") return false;
  return !(error.kind === "skip_result" && error.reason === KEPT_RECORD_REASON);
}

/** The report counts, or names, an item the run did not read. */
function reportShowsMiss(report: unknown): boolean {
  if (report === undefined) return false;
  if (report === null || typeof report !== "object" || Array.isArray(report))
    return true;
  const {
    considered,
    covered,
    gap_keys: gaps,
    required_keys: required,
    hydrated_keys: hydrated,
  } = report as Readonly<Record<string, unknown>>;
  // Both counts are optional: a report without them counts nothing missed.
  if (
    considered !== undefined &&
    covered !== undefined &&
    considered !== covered
  )
    return true;
  if (gaps !== undefined && !(Array.isArray(gaps) && gaps.length === 0))
    return true;
  if (required === undefined) return false;
  if (!Array.isArray(required)) return true;
  const read = new Set(
    (Array.isArray(hydrated) ? hydrated : []).map((key) => canonicalJson(key)),
  );
  return required.some((key) => !read.has(canonicalJson(key)));
}

/** The run counted every item of the stream and read all of them. */
function countedToTheEnd(end: RawEndV1, stream: string): boolean {
  const counted = (report: unknown) => {
    const { considered, covered } = (report ?? {}) as Readonly<
      Record<string, unknown>
    >;
    return (
      Number.isSafeInteger(considered) &&
      considered === covered &&
      !reportShowsMiss(report)
    );
  };
  return (
    counted(
      Object.hasOwn(end.detailCoverage, stream)
        ? end.detailCoverage[stream]
        : undefined,
    ) ||
    end.wholeStreamEvidence.some(
      (proof) => proof.stream === stream && counted(proof.report),
    )
  );
}

/**
 * The selected streams of an ended run it left work undone in. `null` when the
 * evidence cannot be read.
 */
export function missedStreams(rawEnd: unknown): ReadonlySet<string> | null {
  let end: RawEndV1;
  try {
    end = validateRawEnd(rawEnd);
  } catch {
    return null;
  }
  const missed = new Set<string>([
    ...end.preflightExcludedStreams,
    ...end.invalidDetailCoverageStreams,
  ]);
  const all = () => end.selectedStreams.forEach((stream) => missed.add(stream));
  if (end.done.status !== "succeeded") {
    const failed = certifiedFailedStreams(end);
    if (failed === null) all();
    // The failure is about the streams it names. A stream that says nothing
    // for itself is still a miss: the run may have ended before it.
    else
      for (const stream of end.selectedStreams)
        if (failed.includes(stream) || !countedToTheEnd(end, stream))
          missed.add(stream);
  }
  for (const error of end.errors) {
    if (!isMiss(error)) continue;
    if (error.scope.kind === "run") all();
    else missed.add(error.scope.stream);
  }
  for (const [stream, report] of Object.entries(end.detailCoverage))
    if (reportShowsMiss(report)) missed.add(stream);
  for (const { stream, report } of end.wholeStreamEvidence)
    if (reportShowsMiss(report)) missed.add(stream);
  return missed;
}
