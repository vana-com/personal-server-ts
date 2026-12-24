/**
 * PDPP Core §7 grant issuance.
 *
 * Issuance is the moment every request-only convenience becomes a frozen fact.
 * The guard that matters most here is staleness: §7 requires the AS to reject
 * approval if instance eligibility or the reviewed revision changed between
 * the owner seeing the review surface and the approval landing.
 *
 * We enforce that by recomputing the review digest from what we are about to
 * issue and comparing it to the digest the owner approved. Any drift — a newly
 * connected instance changing an auto-resolved handle, a re-fetched
 * declaration, an edited field list — moves the digest and kills the approval.
 * This is a re-derivation, not a stored-value comparison, so it catches drift
 * in inputs that were never persisted alongside the approval.
 */

import { randomHex } from "./crypto.js";
import {
  buildConsentReview,
  chooseDisplayValues,
  computeReviewDigest,
  normalizeClientClaims,
  type DisplayValueShown,
  type RequesterIdentity,
} from "./review.js";
import { resolveCommitments } from "./commitments.js";
import { presentedRequesterIdentity } from "./client-metadata.js";
import {
  resolveSelection,
  type InstanceInventory,
  type OwnerChoices,
} from "./resolve.js";
import {
  AI_TRAINING_PURPOSE,
  grantUsesLockedRules,
  PDPP_DATA_ACCESS_TYPE_V02,
  PDPP_DATA_ACCESS_TYPE_CANDIDATE,
  PDPP_GRANT_VERSION_CANDIDATE,
  PDPP_GRANT_VERSION,
  PDPP_GRANT_VERSION_V02,
  type DeclarationSnapshot,
  type Grant,
  type OwnerConditions,
  type RecipientTerms,
  type SelectionRequest,
  type StreamGrant,
} from "./types.js";

export type IssuanceFailureCode =
  /** The reviewed revision or instance eligibility moved before approval. */
  | "stale_approval"
  /** purpose/ai_training without explicit affirmative consent. */
  | "ai_training_consent_required"
  | "resolution_failed"
  /**
   * v0.2: an owner condition on purpose or retention that the recipient's
   * applicable authority does not cover. Distinct from `access_denied` (a data
   * selection the request's own requirements refuse): this one is about the
   * terms of use, and only the recipient can resolve it.
   */
  | "recipient_terms_unsupported"
  | "access_denied";

export interface IssuanceFailure {
  code: IssuanceFailureCode;
  message: string;
  /**
   * A well-formed request whose required part the final selection cannot
   * meet: a required minimum it misses, or a required stream with no eligible
   * instance.
   */
  terminalRefusal?: "required_minimum_unmet";
}

export type IssuanceResult =
  | { ok: true; grant: Grant; consentEvidence: ConsentEvidence }
  | { ok: false; failure: IssuanceFailure };

/**
 * Retained consent evidence. §6 requires the normalized exact client claims,
 * with attribution, to be bound into the final approval artifact and preserved
 * here — while staying outside the grant, introspection, and RS enforcement.
 * Keeping them in a separate structure from `Grant` is what makes that
 * separation structural rather than a convention someone can forget.
 */
export interface ConsentEvidence {
  review_digest: string;
  approved_at: string;
  /** The exact snapshot identity consent was given against. */
  declaration: { source_id: string; version: string; digest: string };
  /**
   * What final review showed per stream, as bound by review_digest: AS item
   * 51's schema floor and AS item 28's time window. The window keeps the
   * `since`/`until` strings exactly as the owner reviewed them, with no
   * rounding or zone change. A stream with neither member has no entry, and
   * an entry carries only the members its stream had.
   */
  streams?: {
    name: string;
    required_fields?: string[];
    time_window?: {
      type?: "date" | "date-time";
      since?: string;
      until?: string;
    };
  }[];
  client_claims?: { attributed_to: string; commitments: string[] };
  /** Recorded only for purpose codes that require it. */
  explicit_ai_training_consent?: boolean;
  /**
   * v0.2: the terms identity and version the commitments resolved from.
   *
   * v0.2 requires the AS to "retain the evidence identifying those terms and
   * their version with the consent evidence". The version is the load-bearing
   * half: a terms document can change, and without recording which text was in
   * force at approval, "the recipient agreed" is unfalsifiable later.
   *
   * This lives in the consent evidence and NOT in the grant. v0.2 is explicit
   * that Core represents commitments through its existing purpose and
   * retention fields and defines no additional terms object; a terms member on
   * the grant would read as a constraint the RS should enforce, which it is
   * not.
   */
  recipient_terms?: { id: string; version: string };
  /**
   * AS items 15 and 34: what final review showed, as bound into the digest —
   * the requester identity and each declaration display value with its exact
   * string and chosen language tag. Locked-rule grants only. Also records the
   * display values of streams the owner saw on the review and then declined,
   * which final review no longer shows (Core 7.2-13).
   */
  displayed?: {
    client: RequesterIdentity;
    display_values: DisplayValueShown[];
  };
  /**
   * AS item 29: the `subject.id` this client received and how it was chosen.
   * `pairwise` is the only kind this build assigns; an owner-chosen globally
   * resolvable identifier (L1433) is not offered.
   */
  subject_identifier?: { id: string; client_id: string; kind: "pairwise" };
  /**
   * AS item 29: the client receives pairwise instance handles for this grant
   * (`pdpp_pairwise_instances`). The stored grant keeps internal ids; the
   * client's document is derived (`PdppAuthStore.clientGrantView`).
   */
  instance_handles?: "pairwise";
}

export interface IssueGrantInput {
  subjectId: string;
  request: SelectionRequest;
  /** The retained snapshot — the same one validation and review ran against. */
  snapshot: DeclarationSnapshot;
  /** Instance inventory as of *now*, re-read at approval time on purpose. */
  inventory: InstanceInventory;
  /**
   * v0.2 owner narrowing. Ignored for a v0.1 request, and bound into the
   * review digest either way, so an approval cannot carry a narrowing the
   * owner never reviewed.
   */
  ownerChoices?: OwnerChoices;
  /** v0.2: conditions the owner attached beyond narrowing the data. */
  ownerConditions?: OwnerConditions;
  /** v0.2: standing terms the recipient authorized, when the AS tracks them. */
  standingTerms?: RecipientTerms;
  requester: RequesterIdentity;
  /** The digest the owner actually approved. */
  approvedReviewDigest: string;
  /** Exact earlier stream text returned to the owner by this authorization session. */
  previousReviewDisplayValues?: readonly DisplayValueShown[];
  /**
   * Explicit affirmative consent for `purpose/ai_training`. Required only for
   * that code (§6 AI training consent); ignored otherwise.
   */
  explicitAiTrainingConsent?: boolean;
  /** AS-policy grant expiry. Absent means the grant never expires. */
  expiresAt?: string;
  streamDescriptions?: Record<string, string>;
  /** The review's language priority list (AS item 34); see `BuildReviewInput`. */
  languagePriority?: string[];
  now?: Date;
}

/**
 * The display values of streams the owner saw on the review before choosing and
 * then declined. The review that was approved lists those streams by name only,
 * so text the owner relied on when declining them would otherwise be lost
 * (Core 7.2-13: record it in retained evidence, or show it again on final review).
 * The review before the owner's choices is the resolution without them.
 */
function declinedStreamDisplayValues(
  input: IssueGrantInput,
  approvedStreams: StreamGrant[],
): DisplayValueShown[] {
  if (!input.ownerChoices) return [];
  const earlier = resolveSelection(
    input.request,
    input.snapshot,
    input.inventory,
  );
  if (!earlier.ok) return [];
  const approved = new Set(approvedStreams.map((stream) => stream.name));
  return chooseDisplayValues(
    input.snapshot,
    earlier.streams.filter((stream) => !approved.has(stream.name)),
    input.languagePriority ?? [],
    input.streamDescriptions,
    false,
  );
}

function newGrantId(): string {
  return `grt_${randomHex(12)}`;
}

/**
 * Resolve, re-verify the approval, and issue.
 *
 * Deliberately re-runs resolution against the *current* inventory rather than
 * trusting the streams captured at review time. If the owner connected or
 * disconnected an instance while the consent screen was open, resolution now
 * produces different handles, the recomputed digest diverges, and we reject.
 * Trusting the review-time streams would issue a grant the owner never saw.
 */
export function issueGrant(input: IssueGrantInput): IssuanceResult {
  const now = input.now ?? new Date();

  const resolution = resolveSelection(
    input.request,
    input.snapshot,
    input.inventory,
    input.ownerChoices,
  );
  if (!resolution.ok) {
    // v0.2 splits these deliberately. An unsatisfiable required minimum, a
    // declined required stream, or an empty approval is a *refusal* — the
    // request was well-formed and the owner decided; the two are simply
    // incompatible, and the OAuth binding reports it as `access_denied`. Every
    // other resolution failure is drift the owner can recover from by
    // re-reviewing, and stays `resolution_failed`.
    const refused =
      resolution.failure.code === "minimum_not_met" ||
      resolution.failure.code === "required_stream_declined" ||
      resolution.failure.code === "no_streams_approved" ||
      resolution.failure.code === "required_stream_ineligible";
    return {
      ok: false,
      failure: {
        code: refused ? "access_denied" : "resolution_failed",
        message: resolution.failure.message,
        // A required minimum the final choices miss, or a required stream
        // with no eligible instance, is final: the same choices cannot be
        // approved by re-reviewing, so the session ends as a denial.
        ...((resolution.failure.code === "minimum_not_met" ||
          resolution.failure.code === "required_stream_ineligible") && {
          terminalRefusal: "required_minimum_unmet" as const,
        }),
      },
    };
  }

  // Resolve the recipient commitments before deriving the review. v0.2
  // requires them resolved *before* owner approval, and an owner condition
  // outside the recipient's authority means there was never a valid review to
  // approve -- so this refuses rather than silently falling back to the
  // client's original terms.
  const commitmentsResult = resolveCommitments({
    request: input.request,
    ownerConditions: input.ownerConditions,
    standingTerms: input.standingTerms,
    declarationVersion: input.snapshot.version,
  });
  if (!commitmentsResult.ok) {
    return {
      ok: false,
      failure: {
        code: "recipient_terms_unsupported",
        message: commitmentsResult.failure.message,
      },
    };
  }
  const commitments = commitmentsResult.commitments;

  // Gated on the RESOLVED purpose, not the requested one. Under v0.2 an owner
  // condition can substitute the purpose code when the recipient's authority
  // covers it, so checking the request here would let `ai_training` arrive as
  // a substitution and skip the one purpose code Core gives a protocol-level
  // consent requirement.
  if (
    commitments.purpose_code === AI_TRAINING_PURPOSE &&
    input.explicitAiTrainingConsent !== true
  ) {
    return {
      ok: false,
      failure: {
        code: "ai_training_consent_required",
        message:
          "purpose/ai_training requires explicit affirmative consent before a grant may be issued",
      },
    };
  }

  // Re-derive the review the owner would see from what we are about to issue.
  const review = buildConsentReview({
    commitments,
    subjectId: input.subjectId,
    request: input.request,
    snapshot: input.snapshot,
    resolvedStreams: resolution.streams,
    omittedStreams: resolution.omittedStreams,
    requestedStreams: resolution.requestedStreams,
    requester: input.requester,
    expiresAt: input.expiresAt,
    streamDescriptions: input.streamDescriptions,
    languagePriority: input.languagePriority,
  });

  if (review.review_digest !== input.approvedReviewDigest) {
    return {
      ok: false,
      failure: {
        code: "stale_approval",
        message:
          "the reviewed selection or instance eligibility changed before approval; a new review is required",
      },
    };
  }

  const isV02 = input.request.type === PDPP_DATA_ACCESS_TYPE_V02;

  const presentedRequester = presentedRequesterIdentity(input.requester);
  const grant: Grant = {
    version:
      input.request.type === PDPP_DATA_ACCESS_TYPE_CANDIDATE
        ? PDPP_GRANT_VERSION_CANDIDATE
        : isV02
          ? PDPP_GRANT_VERSION_V02
          : PDPP_GRANT_VERSION,
    grant_id: newGrantId(),
    issued_at: now.toISOString(),
    subject: { id: input.subjectId },
    client: {
      client_id: input.requester.client_id,
      // §7: retained client_display is the AS-resolved identity, not raw
      // inline input. `requester.display` already went through resolution.
      ...(presentedRequester.display && {
        client_display: presentedRequester.display,
      }),
    },
    // Provenance comes from the accepted declaration, never from the request.
    source: { kind: input.snapshot.source_kind, id: input.snapshot.source_id },
    source_declaration: { version: input.snapshot.version },
    // The *resolved* commitments, not the raw request: an owner condition
    // covered by the recipient's authority is the commitment that was
    // reviewed, so it is the one that belongs in the grant.
    purpose_code: commitments.purpose_code,
    ...(commitments.purpose_description && {
      purpose_description: commitments.purpose_description,
    }),
    access_mode: input.request.access_mode,
    streams: resolution.streams,
    ...(input.request.selection_preset && {
      selection_preset: input.request.selection_preset,
    }),
    ...(commitments.retention && { retention: commitments.retention }),
    ...(input.expiresAt && { expires_at: input.expiresAt }),
    // v0.2: what was asked for, beside what was approved. The client must be
    // able to work from the owner's actual approval *including* any narrowing,
    // and §7 forbids it reconstructing that from its own copy of the request.
    ...(isV02 &&
      resolution.requestedStreams && {
        requested: {
          streams: resolution.requestedStreams,
          ...(resolution.omittedStreams && {
            omitted_streams: resolution.omittedStreams,
          }),
        },
      }),
  };

  const normalizedClaims = normalizeClientClaims(input.request.client_claims);
  const reviewedStreams = review.data.streams.flatMap(
    ({ name, required_fields, time_constraint }) => {
      const { since, until } = time_constraint ?? {};
      // The format comes from the issued grant, not the review: a v0.2 review
      // shows the declared format so the surface can say whose day a date is,
      // but a v0.2 grant carries none and its retained window must not either.
      const type = resolution.streams.find((s) => s.name === name)
        ?.time_constraint?.type;
      const hasWindow = since !== undefined || until !== undefined;
      if (required_fields === undefined && !hasWindow) return [];
      return [
        {
          name,
          ...(required_fields !== undefined && {
            required_fields: [...required_fields],
          }),
          ...(hasWindow && {
            time_window: {
              ...(type !== undefined && { type }),
              ...(since !== undefined && { since }),
              ...(until !== undefined && { until }),
            },
          }),
        },
      ];
    },
  );
  const consentEvidence: ConsentEvidence = {
    review_digest: review.review_digest,
    approved_at: now.toISOString(),
    ...(reviewedStreams.length > 0 && { streams: reviewedStreams }),
    declaration: {
      source_id: input.snapshot.source_id,
      version: input.snapshot.version,
      digest: input.snapshot.digest,
    },
    ...(normalizedClaims && {
      client_claims: {
        attributed_to: input.requester.display_name,
        commitments: normalizedClaims,
      },
    }),
    ...(commitments.purpose_code === AI_TRAINING_PURPOSE && {
      explicit_ai_training_consent: true,
    }),
    recipient_terms: commitments.evidence,
    ...(review.display_values && {
      displayed: {
        client: presentedRequester,
        display_values: [
          ...review.display_values,
          ...(input.previousReviewDisplayValues === undefined
            ? declinedStreamDisplayValues(input, resolution.streams)
            : input.previousReviewDisplayValues.filter(
                (value) =>
                  !review.display_values?.some(({ id }) => id === value.id),
              )),
        ],
      },
    }),
  };

  return { ok: true, grant, consentEvidence };
}

/**
 * AS item 29 / spec-core L1427-L1435: give a locked-rule grant the client's
 * pairwise `subject.id`, and record it in consent evidence.
 *
 * Applied after issuance validation, once the caller has the durable
 * assignment (`PdppAuthStore.pairwiseSubjectId`). The internal subject stays
 * the stored grant's `subjectId` and the introspection `subject_id`, which go
 * only to the RS. v0.2 and pre-lock grants are returned unchanged: their
 * revisions define `subject.id` as the subject identifier itself.
 */
export function withPairwiseSubject(
  issued: { grant: Grant; consentEvidence: ConsentEvidence },
  pairwiseId: string,
): { grant: Grant; consentEvidence: ConsentEvidence } {
  // Every newly issued grant gets the pairwise `subject.id` (review F8: no
  // new grant carries the internal subject, which on a PS is the owner's
  // wallet address). Pairwise instance handles are a locked-rule (v0.1.0)
  // requirement; the private v0.2 revision keeps stored instance ids.
  const locked = grantUsesLockedRules(issued.grant);
  return {
    grant: { ...issued.grant, subject: { id: pairwiseId } },
    consentEvidence: {
      ...issued.consentEvidence,
      subject_identifier: {
        id: pairwiseId,
        client_id: issued.grant.client.client_id,
        kind: "pairwise",
      },
      ...(locked && { instance_handles: "pairwise" as const }),
    },
  };
}

/** Re-export so callers get the digest helper from the issuance seam. */
export { computeReviewDigest };
