/**
 * Owner-facing statements about held data (spec-core §7).
 *
 *   - final owner review: what happens to held data after the grant ends
 *     (L1286-L1299, AS item 45), and the independent-recipient restriction
 *     (L1284);
 *   - `keep` on an ending path: the surviving-use terms and the retention
 *     limit (L1576);
 *   - `delete`: the stop-use and deletion statements Erasure requires
 *     (L1660-L1662, AS item 43);
 *   - narrowing: the effect of each disposition (L1529, AS item 46);
 *   - lifecycle recovery approval (L1804);
 *   - owner actions recorded while the history is unavailable (L1827).
 *   - lifecycle durability and its limits (L1810-L1829, AS item 44).
 *
 * This build supports no processing permission (AS item 14, case O7), so the
 * processing-permission variants of these statements never apply. The
 * functions still take the permission set so a future profile cannot reach a
 * surface without its statement.
 *
 * Every statement describes duties of a conforming client, never proof of
 * remote deletion (L1660).
 */

import type { Retention } from "./types.js";

export interface HeldDataTermsInput {
  retention?: Retention;
  /** Processing permissions on the grant. Always empty in this build. */
  processingPermissions?: readonly string[];
}

function retentionLimit(retention?: Retention): string {
  if (!retention) {
    return "The app states no retention limit, so it may keep the data until it receives a deletion request.";
  }
  const days = /^P(\d+)D$/.exec(retention.max_duration)?.[1];
  const span = days ? `${days} days` : retention.max_duration;
  return `The app may keep each record for at most ${span} after it first received it, then must ${
    retention.on_expiry === "anonymize"
      ? "make it non-identifiable or delete it"
      : "delete it"
  }.`;
}

/**
 * L1627 and L1166: the learned-parameters exception applies only to a model
 * trained under a processing permission, and v0.1.0 defines none, so today's
 * statements leave it out. A future profile gets its own conditional wording.
 */
const LEARNED_PARAMETERS =
  "learned parameters of a model that the app trained with your separate permission to train on this data";

/** L1286-L1299 + L1284: final owner review, AS item 45. */
export function finalReviewHeldDataStatements(input: HeldDataTermsInput): {
  after_grant_ends: string[];
  onward_disclosure: string;
} {
  const processing = (input.processingPermissions ?? []).length > 0;
  const statements = [
    processing
      ? "After this access ends, the app may keep the data it received, but it has no ordinary use of it. Processing continues only under authority already issued, until that authority's stop time."
      : "After this access ends, the app may keep using the data it received for the approved purpose, unless you ask for deletion.",
    retentionLimit(input.retention),
    ...(input.retention
      ? []
      : ["You can decline a request that states no retention limit."]),
    "You can ask for deletion at any time while the app may hold the data.",
    "The app learns of a deletion request you make here only when it next gets an answer from your server. While it runs, it tries at least once a day. After a failed try it retries every hour, and during a long outage it still tries at least daily.",
    "A try is not an answer, and there is no maximum delay.",
    "An app that is not running does not check. It learns of a deletion request only when it next runs and checks.",
    processing
      ? "If your server stops answering for good, the app may keep the data, but your server's silence never extends processing authority or permits ordinary use."
      : `If your server stops answering for good, the app may keep using the data for the approved purpose${
          input.retention
            ? " until its retention limit"
            : " with no time limit, because it states no retention limit"
        }.`,
    `A deletion covers all data the app received through this access, its derivatives (everything made from it), and copies held by parties acting for the app and in backups. The exceptions are ${processing ? `${LEARNED_PARAMETERS}, ` : ""}data made non-identifiable before the request, copies the app got independently through other access, and copies the law requires it to keep.`,
    "Any retention limit the app stated still applies to all of this.",
    "If the app offers deletion, deleting inside it binds the app at once. That is an instruction, not instant physical deletion.",
  ];
  return {
    after_grant_ends: statements,
    // L1284: a client duty, not technical prevention.
    onward_disclosure:
      "This access does not let the app give your data to an independent recipient, such as a lender, adviser or another company that would use it for itself. Companies that only process the data for the app, under the same rules, are not independent recipients. This is a rule the app must follow. Your server cannot stop the app from sharing a copy it already holds.",
  };
}

/** L1576: what `keep` means on an ending path. */
export function keepStatement(input: HeldDataTermsInput): {
  surviving_use: string;
  retention_limit: string;
} {
  const processing = (input.processingPermissions ?? []).length > 0;
  return {
    surviving_use: processing
      ? "The app may keep the data it holds under this grant but has no ordinary use of it; processing continues only under authority already issued, until its stop time."
      : "The app may keep the data it already received and keep using it only for the approved purpose. It may not give the data to an independent recipient.",
    retention_limit: retentionLimit(input.retention),
  };
}

function day(iso: string): string {
  return iso.slice(0, 10);
}

/**
 * L1660: the statements the AS makes when the owner chooses `delete`.
 * `stopUseBy` is the effective time plus the stop-use bound, or, for an
 * advance election, a description of the effective event.
 */
export function deleteStatements(
  input: HeldDataTermsInput & {
    stopUseBy?: string;
    advanceEvent?: string;
  },
): string[] {
  const processing = (input.processingPermissions ?? []).length > 0;
  const stopUse = input.advanceEvent
    ? `within 48 hours after ${input.advanceEvent} if it receives the request by then, and at once if it receives it later`
    : input.stopUseBy
      ? `by ${input.stopUseBy} if it receives it by then, and at once if it receives it later`
      : "within 48 hours after the request takes effect if it receives it by then, and at once if it receives it later";
  return [
    `The app must stop using the data this request covers as soon as practicable after it receives this request: ${stopUse}.`,
    "It must delete that data within 30 days of receiving the request, or earlier when a record reaches its retention limit.",
    "The app learns of this request only when it gets an answer from your server. While it runs, the app tries daily to check with your server. A try is not a received request, and there is no maximum delivery delay.",
    "An app that is not running does not check. It learns of this request only when it next runs and checks.",
    "If your server is offline, the app cannot learn of the request until your server answers.",
    processing
      ? "If your server never answers again before the app receives this request, the app may keep the data but gains no use or processing authority."
      : `If your server never answers again before the app receives this request, the app may keep using the data for the approved purpose ${
          input.retention
            ? "until its retention limit"
            : "with no time limit, because it stated none"
        }.`,
    "If the app offers deletion, deleting inside it binds the app at once. That is an instruction, not instant physical deletion.",
    `The request covers all data the app received through this access, its derivatives (everything made from it), and copies held by parties acting for the app and in backups. ${processing ? `${LEARNED_PARAMETERS[0].toUpperCase()}${LEARNED_PARAMETERS.slice(1)}, data` : "Data"} made non-identifiable before the request, copies acquired independently through other access, and legally required copies may remain.`,
    "These are duties the app must follow. They are not proof of remote deletion, and your server cannot check that the app followed them.",
  ];
}

/** L1529: the narrowing surface states the effect of each disposition. */
export function narrowingStatements(): { keep: string; delete: string } {
  return {
    delete:
      'Delete: the app must delete its copy of the data from the old access. The exceptions listed below apply, such as copies the law requires it to keep. Below, "this access" means the old access. Only data that the new access covers can come back, by the app reading it again.',
    keep: "Keep: after the old access ends, the app keeps its existing copy of the data and may keep using it on that access's terms, including data that the new access does not cover.",
  };
}

/** L1804: what lifecycle recovery permits. */
export const RECOVERY_STATEMENT =
  "Approving lets this app check whether it may keep the data from the access listed, tell your server that it received deletion requests and finished deleting, and pass on deletion requests you made inside the app. It does not let the app read your data, and it gives the app no permission to process it.";

/** L1827: the owner surface for an action recorded while history is unavailable. */
export const PENDING_HISTORY_STATEMENT =
  "Your server cannot yet confirm that its history of approvals and changes is complete. Your request is recorded and pending. It will take effect before your server answers anything about the access it affects. Until then, your server issues no tokens, tells no service that the access is still valid, and tells no app that it may keep using data from that access. Read access ends within 60 seconds. A service that already checked the access may keep relying on that answer, but only within that answer's original cache lifetime and the read deadline that applies to it.";

/**
 * L1810-L1829, AS item 44: the durability this server actually provides,
 * served to the owner (lifecycle history and the delete review) so Account
 * can show it, not only documented. A plain-language version of
 * docs/pdpp-durability-statement.md; keep the facts in step (the document
 * says "anchor file" where this text says "checkpoint file").
 */
export const DURABILITY_STATEMENT: string[] = [
  "Your server records each revoked access, deletion request, approval, redeemed code, used-up single-use approval and replaced refresh token in a history log, in the same step as the change itself. Each log entry is chained to the one before it. Before your server confirms the change, it saves a checkpoint file outside the database. If that save fails, your server does not confirm the change.",
  "When your server starts, it compares the database with the checkpoint. If the database was restored alone from an older copy, was replaced, or the checkpoint is missing or unreadable, your server notices. It then stops issuing tokens and giving positive answers, and waits for you to re-establish the history. Re-establishing the history restores the recorded deletion requests and ends every access that is still active, so each app must ask for new access.",
  "By default the database, the checkpoint and the list of actions waiting to be applied are on one disk. Your server does not promise that any record survives the loss of that disk or of the whole machine. A copy kept elsewhere can be restored, but your server may not notice that the restored copy is older (see below). A power cut can also lose changes your server already confirmed, for example if the disk said it had saved them when it had not, or if the system would not save the folder that holds a new file.",
  "Your server cannot notice a rollback that puts the checkpoint back together with the database. This happens if you revert a virtual-machine, container-volume, filesystem or disk snapshot, restore the whole storage folder from a backup, or copy an older storage folder onto a new machine. The two then agree with each other.",
  "After such a rollback, your server can act on a history that is missing an event it had already confirmed. A rollback it cannot notice can bring back access you had revoked (with its access tokens and refresh tokens), single-use approvals that were already used, and one-time codes that apps had already used to get access, if those codes have not yet expired. It can bring back refresh tokens that were already replaced, without noticing their reuse. It can also lose recorded keep or delete choices, deletion requests and deletion reports.",
];

/** L1662: "sent on 2 November; no receipt reported". */
export function stageSummary(stage: {
  latest: string;
  acceptedAt: string;
  firstReturnedAt: string | null;
  receiptReportedAt: string | null;
  completedReportedAt: string | null;
  retainedReported: boolean;
}): string {
  if (stage.completedReportedAt)
    return `completion reported for ${day(stage.completedReportedAt)}`;
  if (stage.retainedReported)
    return "deletion reported complete except legally retained data";
  if (stage.receiptReportedAt)
    return `receipt reported for ${day(stage.receiptReportedAt)}`;
  if (stage.firstReturnedAt)
    return `sent on ${day(stage.firstReturnedAt)}; no receipt reported`;
  return `requested on ${day(stage.acceptedAt)}; not yet sent`;
}
