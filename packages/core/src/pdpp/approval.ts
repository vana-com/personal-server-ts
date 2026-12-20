/**
 * Authorization sessions and authenticated owner approval.
 *
 * This is the module that decides whether a consent decision is real. The
 * threat it exists to stop is an approval that looks right — correct session,
 * correct review digest, arriving from the first-party consent UI — but that
 * no authenticated owner actually made.
 *
 * The rule: **affiliation is not authentication.** The AS does not accept an
 * approval because it came from an allowlisted origin, a first-party console,
 * a shared UI/server secret, or a signed assertion from the consent broker
 * saying "the owner agreed". Each of those authenticates a *channel* or
 * delegates the decision to a browser-reachable component; compromise it and
 * it mints approvals for any subject. Instead, the owner authenticates to the
 * PS itself, and the resulting owner token — resolved through the same token
 * service the RS uses — is what authorizes the decision. The consent UI
 * forwards that token; it can never substitute for it.
 *
 * Two independent checks must both pass, and neither implies the other:
 *
 *   1. The caller presents an active token with `pdpp_token_kind: "owner"`
 *      whose `subject_id` equals the session's subject. Possession of the
 *      session id is not authority over it.
 *   2. The presented `review_digest` matches a re-derivation over what is
 *      about to be issued (§7 staleness). Authenticating the owner does not
 *      excuse approving something other than what they reviewed.
 */

import { grantEndAllowsIssuing } from "./grant-end.js";
import { randomHex } from "./crypto.js";
import {
  buildConsentReview,
  type ConsentReviewModel,
  type DisplayValueShown,
  type ExistingGrant,
  type RequesterIdentity,
} from "./review.js";
import { issueGrant, type ConsentEvidence } from "./issuance.js";
import {
  expandSelections,
  streamIsOmitted,
  resolveSelection,
  type InstanceInventory,
  type OwnerChoices,
} from "./resolve.js";
import type { AuthorizationAttemptLink, PdppAuthStore } from "./auth-state.js";
import type { PdppTokenService } from "./tokens.js";
import { resolveCommitments } from "./commitments.js";
import {
  PDPP_DATA_ACCESS_TYPE_CANDIDATE,
  isSupportedPersistedGrant,
  type DeclarationSnapshot,
  type Grant,
  type OwnerConditions,
  type RecipientTerms,
  type SelectionRequest,
} from "./types.js";

/** How long an owner has to act on a consent screen before it goes stale. */
export const REVIEW_SESSION_TTL_SECONDS = 10 * 60;

export type SessionState = "pending" | "approved" | "denied";

export interface AuthorizationSession {
  session_id: string;
  /** The subject this session belongs to. An approval must authenticate as this. */
  subject_id: string;
  /** Private, immutable Personal Server ingress commitment. Not part of the review envelope. */
  authorization_attempt?: AuthorizationAttemptLink;
  request: SelectionRequest;
  snapshot: DeclarationSnapshot;
  requester: RequesterIdentity;
  redirect_uri: string;
  state_param?: string;
  /** RFC 7636 challenge, carried to the authorization code minted on approval. */
  code_challenge?: string;
  code_challenge_method?: string;
  expires_at: string;
  status: SessionState;
  /** AS-policy grant expiry carried into issuance. */
  grant_expires_at?: string;
  stream_descriptions?: Record<string, string>;
  /** The owner's optional reason for denying. Never sent to the client. */
  denial_reason?: string;
  /**
   * The parseable `ui_locales` tags of the authorization request, in request
   * order (spec-core L1073, L1079). Drives the display-language choice the
   * review binds (AS item 34). Never part of the grant.
   */
  language_priority?: string[];
  /** Exact stream text from successful owner review responses; never used to authorize data. */
  reviewed_stream_display_values?: DisplayValueShown[];
  /**
   * Set when an owner-dependent check failed when the request arrived:
   * private declaration acceptance, declaration-dependent validation, or the
   * owner token's instance scope (spec-core L1220-L1222). The session still
   * opens, with the same response a valid request gets, so the client cannot
   * tell the two apart (L1238). Review and approval then refuse with
   * `selection_refused` and this owner-only explanation; the client sees only
   * the `access_denied` an owner's decline produces (L1230). Never sent to
   * the client.
   */
  ineligible?: { message: string };
}

export type ApprovalFailureCode =
  /** No owner token, an inactive one, a client token, or the wrong subject. */
  | "unauthorized"
  | "session_not_found"
  | "stale_review"
  | "ai_training_consent_required"
  /** The session is already decided. Not a v0.2 refusal — see below. */
  | "access_denied"
  /**
   * v0.2: the owner's choices cannot satisfy the request's own requirements —
   * a declined required stream, an unmet required minimum, or an approval with
   * no stream left. PR #1 names `access_denied` as the OAuth error for this,
   * but it is deliberately a *separate* Core code from the already-decided
   * `access_denied` above: the two want different HTTP statuses and different
   * consent-UI handling (adjust your choices vs. start over), and collapsing
   * them changed the status of the existing session-state case.
   */
  | "selection_refused"
  /**
   * v0.2: an owner condition on purpose or retention the recipient's authority
   * does not cover. Separate from `selection_refused` because the resolution
   * differs: the owner can adjust a selection themselves, but only the
   * recipient can accept a term.
   */
  | "recipient_terms_unsupported"
  | "unsupported_instance_fan_in"
  | "invalid_request";

export interface ApprovalFailure {
  code: ApprovalFailureCode;
  message: string;
  /** Only the final approval path may return this terminal refusal. */
  terminalRefusal?: "required_minimum_unmet";
}

export type ApprovalResult =
  | { ok: true; grant: Grant; consentEvidence: ConsentEvidence }
  | { ok: false; failure: ApprovalFailure };

/**
 * In-memory pending-session store. Sessions are short-lived and pre-decision,
 * so they hold no issued authority — losing them on restart costs an owner a
 * re-click, not a grant. Issued grants and tokens go to SQLite, where
 * durability actually matters.
 */
export class AuthorizationSessionStore {
  private readonly sessions = new Map<string, AuthorizationSession>();

  constructor(snapshot: readonly AuthorizationSession[] = []) {
    for (const session of snapshot)
      this.sessions.set(session.session_id, session);
  }

  snapshot(now: Date): AuthorizationSession[] {
    return [...this.sessions.values()].filter(
      (session) => Date.parse(session.expires_at) > now.getTime(),
    );
  }

  create(input: {
    subjectId: string;
    request: SelectionRequest;
    snapshot: DeclarationSnapshot;
    authorizationAttempt?: AuthorizationAttemptLink;
    requester: RequesterIdentity;
    redirectUri: string;
    stateParam?: string;
    codeChallenge?: string;
    codeChallengeMethod?: string;
    grantExpiresAt?: string;
    streamDescriptions?: Record<string, string>;
    languagePriority?: string[];
    ineligible?: { message: string };
    now?: Date;
  }): AuthorizationSession {
    const now = input.now ?? new Date();
    const session: AuthorizationSession = {
      session_id: `as_${randomHex(16)}`,
      subject_id: input.subjectId,
      request: input.request,
      snapshot: input.snapshot,
      requester: input.requester,
      redirect_uri: input.redirectUri,
      ...(typeof input.stateParam === "string" && {
        state_param: input.stateParam,
      }),
      ...(input.codeChallenge && { code_challenge: input.codeChallenge }),
      ...(input.codeChallengeMethod && {
        code_challenge_method: input.codeChallengeMethod,
      }),
      expires_at: new Date(
        now.getTime() + REVIEW_SESSION_TTL_SECONDS * 1000,
      ).toISOString(),
      status: "pending",
      ...(input.grantExpiresAt !== undefined && {
        grant_expires_at: input.grantExpiresAt,
      }),
      ...(input.streamDescriptions && {
        stream_descriptions: input.streamDescriptions,
      }),
      ...(input.languagePriority &&
        input.languagePriority.length > 0 && {
          language_priority: input.languagePriority,
        }),
      ...(input.authorizationAttempt && {
        authorization_attempt: input.authorizationAttempt,
      }),
      ...(input.ineligible && { ineligible: input.ineligible }),
    };
    this.sessions.set(session.session_id, session);
    return session;
  }

  get(sessionId: string): AuthorizationSession | null {
    return this.sessions.get(sessionId) ?? null;
  }

  setStatus(sessionId: string, status: SessionState): void {
    const session = this.sessions.get(sessionId);
    if (session) session.status = status;
  }

  /**
   * Replace the end date a pending session will issue. Used when the owner
   * opens a review after the date fixed at `/authorize` has already passed:
   * the review then shows, and the approval then issues, a fresh date.
   */
  setGrantExpiry(sessionId: string, grantExpiresAt: string | undefined): void {
    const session = this.sessions.get(sessionId);
    if (!session) return;
    if (grantExpiresAt !== undefined) session.grant_expires_at = grantExpiresAt;
    else delete session.grant_expires_at;
  }

  /**
   * Retain the owner's reason for denying, beside the denial itself.
   *
   * Kept on the session rather than in the grant store because there is no
   * grant: a denial produces no authorization, and the reason is the owner's
   * note about a decision, not a term of one.
   */
  setDenialReason(sessionId: string, reason: string): void {
    const session = this.sessions.get(sessionId);
    if (session) session.denial_reason = reason;
  }
}

/**
 * Authenticate the caller as the owner of a session.
 *
 * Returns the session only when the token is an active *owner* token for that
 * exact subject. Every failure collapses to `session_not_found` rather than a
 * distinguishable "wrong owner" — otherwise a caller holding any valid owner
 * token could probe session ids to learn which ones exist and whose they are.
 */
function authenticateOwner(
  sessions: AuthorizationSessionStore,
  tokens: PdppTokenService,
  sessionId: string,
  ownerToken: string | undefined,
  now: Date,
):
  | { ok: true; session: AuthorizationSession }
  | { ok: false; failure: ApprovalFailure } {
  if (!ownerToken) {
    return {
      ok: false,
      failure: {
        code: "unauthorized",
        message:
          "an authenticated owner session is required to decide an authorization",
      },
    };
  }

  const context = tokens.resolveToken(ownerToken, now);
  // A client token must never approve a grant — that would let the requesting
  // application authorize itself.
  if (!context.active || context.tokenKind !== "owner" || !context.subjectId) {
    return {
      ok: false,
      failure: {
        code: "unauthorized",
        message: "owner token is missing, inactive, or not an owner token",
      },
    };
  }

  const session = sessions.get(sessionId);
  if (!session) {
    return {
      ok: false,
      failure: {
        code: "session_not_found",
        message: "authorization session not found",
      },
    };
  }

  // The binding that matters: this owner must be *this session's* owner.
  if (session.subject_id !== context.subjectId) {
    return {
      ok: false,
      failure: {
        code: "session_not_found",
        message: "authorization session not found",
      },
    };
  }

  if (Date.parse(session.expires_at) <= now.getTime()) {
    return {
      ok: false,
      failure: {
        code: "session_not_found",
        message: "authorization session has expired",
      },
    };
  }

  return { ok: true, session };
}

/**
 * A stream the owner must pick an instance for before the review can resolve.
 *
 * §6 is strict that omitting `instance_ids` never means fan-in, so a stream
 * with several eligible handles and none named is a decision only the owner
 * can make. Surfacing the candidates as first-class review data is what turns
 * that from a dead-end resolution failure into a consent step: the UI renders
 * the choice, the owner picks, and the pick flows back through
 * `instanceChoices` on the next review fetch and on approval.
 */
export interface InstanceChoice {
  stream: string;
  candidates: string[];
}

export interface ReviewFetchResult {
  session_id: string;
  /** Present only once every stream resolves. Absent while a choice is pending. */
  review?: ConsentReviewModel;
  /**
   * Non-empty when the owner must choose instance handles before there is a
   * decision to review. The UI collects these and re-fetches with the picks.
   */
  instance_choice_required?: InstanceChoice[];
  expires_at: string;
}

/**
 * Overlay the owner's explicit instance picks onto the inventory.
 *
 * A pick narrows the eligible set for that stream to exactly what the owner
 * chose — it never widens it. Intersecting with the real inventory is what
 * stops a caller from "choosing" a handle the owner has not connected, so an
 * owner choice cannot become an escalation path.
 */
function withInstanceChoices(
  inventory: InstanceInventory,
  choices: Record<string, string[]> | undefined,
): InstanceInventory {
  if (!choices) return inventory;
  return {
    eligibleFor(streamName: string): string[] {
      const eligible = inventory.eligibleFor(streamName);
      const chosen = choices[streamName];
      if (!chosen || chosen.length === 0) return eligible;
      return chosen.filter((handle) => eligible.includes(handle));
    },
  };
}

/**
 * Find every stream that needs an owner choice, rather than stopping at the
 * first. A UI that asked about one stream at a time would make the owner
 * approve a moving target across several round trips.
 *
 * The streams are expanded by `expandSelections` — the same function
 * resolution uses — so the three ways of naming streams (an explicit list, a
 * wildcard, a `selection_preset`) all reach this step. They must: "omission
 * is not fan-in, the owner picks" is a property of the request, not of the
 * syntax it was written in.
 *
 * Deriving the list here instead let a preset expand to nothing, so the owner
 * was never offered a choice, while resolution expanded it to a stream with
 * two eligible instances and returned `instance_choice_required` — which this
 * module then reported as an invalid request. A valid preset was unapprovable
 * on any source with two connected instances, and the owner had no way to
 * move. Sharing the expansion is what makes that class of divergence
 * impossible rather than merely fixed.
 */
function pendingInstanceChoices(
  session: AuthorizationSession,
  inventory: InstanceInventory,
  ownerChoices?: OwnerChoices,
): InstanceChoice[] {
  const choices: InstanceChoice[] = [];

  for (const stream of expandSelections(session.request, session.snapshot)) {
    if (streamIsOmitted(session.request, stream, ownerChoices)) continue;
    // An explicitly named handle set is already a decision; no choice needed.
    if (stream.instance_ids && stream.instance_ids.length > 0) continue;
    const eligible = inventory.eligibleFor(stream.name);
    if (eligible.length > 1) {
      choices.push({ stream: stream.name, candidates: eligible });
    }
  }
  return choices;
}

/**
 * This client's currently-active grants for this owner, newest first —
 * excludes revoked, expired, and consumed single-use grants, and never
 * carries tokens, consent evidence, or review digests: informational only.
 */
function existingActiveGrantsForClient(
  store: PdppAuthStore,
  subjectId: string,
  clientId: string,
  now: Date,
  instanceIds?: string[],
): ExistingGrant[] {
  return store
    .listGrantsForSubject(subjectId)
    .filter((stored) => stored.clientId === clientId)
    .filter(
      (stored) =>
        // A pre-lock grant is not an existing grant: it needs fresh consent.
        isSupportedPersistedGrant(stored.grant) &&
        store.grantStatus(stored, now) === "active" &&
        !(stored.grant.access_mode === "single_use" && stored.consumedAt),
    )
    .filter((stored) =>
      instanceIds
        ? stored.grant.streams.every((stream) =>
            stream.instance_ids.every((instanceId) =>
              instanceIds.includes(instanceId),
            ),
          )
        : true,
    )
    .map((stored) => ({
      grant_id: stored.grant.grant_id,
      issued_at: stored.grant.issued_at,
      ...(stored.grant.expires_at && { expires_at: stored.grant.expires_at }),
      access_mode: stored.grant.access_mode,
      purpose_code: stored.grant.purpose_code,
      streams: stored.grant.streams.map((s) => ({
        name: s.name,
        fields: s.fields,
      })),
    }));
}

/**
 * Build the review an authenticated owner sees.
 *
 * Resolution runs here against current inventory, so the digest the owner is
 * handed reflects the world as it is right now. If it changes before they
 * approve, `approveAuthorization` will re-derive a different digest and reject.
 */
export function fetchReview(input: {
  sessions: AuthorizationSessionStore;
  tokens: PdppTokenService;
  sessionId: string;
  ownerToken: string | undefined;
  inventory: InstanceInventory;
  /** The owner's instance picks, keyed by stream, from a prior choice step. */
  instanceChoices?: Record<string, string[]>;
  /**
   * The owner's v0.2 narrowing so far. The review re-resolves against it, so
   * the surface always shows the *current* proposal and its digest — which is
   * what the owner then approves. A narrowing that would refuse issuance
   * surfaces here as a failure rather than at approval, so the owner learns
   * their choice is incompatible while they can still change it.
   */
  ownerChoices?: OwnerChoices;
  /** v0.2: conditions the owner attached beyond narrowing the data. */
  ownerConditions?: OwnerConditions;
  /** v0.2: standing terms the recipient authorized, when the AS tracks them. */
  standingTerms?: RecipientTerms;
  /**
   * When given, the review lists this requesting client's other active
   * grants for this owner, so the consent surface can say what is already
   * shared. Approval itself is unaffected either way.
   */
  store?: PdppAuthStore;
  /**
   * Optional owner-token instance scope for `existing_grants`. When present,
   * only grants wholly contained by this scope are included in the review.
   */
  existingGrantInstanceIds?: string[];
  now?: Date;
}):
  | { ok: true; result: ReviewFetchResult }
  | { ok: false; failure: ApprovalFailure } {
  const now = input.now ?? new Date();
  const auth = authenticateOwner(
    input.sessions,
    input.tokens,
    input.sessionId,
    input.ownerToken,
    now,
  );
  if (!auth.ok) return auth;

  const { session } = auth;
  if (session.status !== "pending") {
    return {
      ok: false,
      failure: {
        code: "access_denied",
        message: "authorization session is already decided",
      },
    };
  }

  // spec-core L1228: an owner-dependent failure is explained to the
  // authenticated owner only; the only thing the client ever sees is the
  // `access_denied` the owner's decline produces (deny route).
  if (session.ineligible) {
    return {
      ok: false,
      failure: {
        code: "selection_refused",
        message: session.ineligible.message,
      },
    };
  }

  if (
    requestsFanIn(
      session.request,
      session.snapshot,
      input.instanceChoices,
      input.ownerChoices,
    )
  ) {
    return {
      ok: false,
      failure: {
        code: "unsupported_instance_fan_in",
        message: "Select one connection per stream",
      },
    };
  }

  const inventory = withInstanceChoices(input.inventory, input.instanceChoices);

  // Surface outstanding choices before attempting resolution: an unresolvable
  // instance is a consent step, not an error the owner can do nothing about.
  const choices = pendingInstanceChoices(
    session,
    inventory,
    input.ownerChoices,
  );
  if (choices.length > 0) {
    return {
      ok: true,
      result: {
        session_id: session.session_id,
        instance_choice_required: choices,
        expires_at: session.expires_at,
      },
    };
  }

  const resolution = resolveSelection(
    session.request,
    session.snapshot,
    inventory,
    input.ownerChoices,
  );
  // A candidate's optional streams start unselected. With none selected yet
  // the owner still needs the review to choose from; only issuance refuses
  // an empty grant (`approveAuthorization` resolves again and refuses it).
  const pendingSelection =
    !resolution.ok &&
    resolution.failure.code === "no_streams_approved" &&
    session.request.type === PDPP_DATA_ACCESS_TYPE_CANDIDATE;
  if (!resolution.ok && !pendingSelection) {
    // A narrowing incompatible with the request's own requirements is the
    // owner's choice colliding with the client's floor, not a malformed
    // request. Reporting it as `access_denied` is what lets the consent UI
    // say "this combination cannot be approved" and let the owner adjust,
    // rather than routing them to a bug report.
    const refused =
      resolution.failure.code === "minimum_not_met" ||
      resolution.failure.code === "required_stream_declined" ||
      resolution.failure.code === "no_streams_approved" ||
      resolution.failure.code === "required_stream_ineligible";
    return {
      ok: false,
      failure: {
        code: refused ? "selection_refused" : "invalid_request",
        message: resolution.failure.message,
      },
    };
  }

  // Resolved before the review is built, so an uncovered owner condition is
  // reported to the surface rather than thrown out of `buildConsentReview`.
  // v0.2 requires the owner to see the resolved commitments before approving,
  // which means there is no review to show when they cannot be resolved.
  const commitments = resolveCommitments({
    request: session.request,
    ownerConditions: input.ownerConditions,
    standingTerms: input.standingTerms,
    declarationVersion: session.snapshot.version,
  });
  if (!commitments.ok) {
    return {
      ok: false,
      failure: {
        code: "recipient_terms_unsupported",
        message: commitments.failure.message,
      },
    };
  }

  const review = buildConsentReview({
    commitments: commitments.commitments,
    subjectId: session.subject_id,
    request: session.request,
    snapshot: session.snapshot,
    ...(resolution.ok
      ? {
          resolvedStreams: resolution.streams,
          omittedStreams: resolution.omittedStreams,
          requestedStreams: resolution.requestedStreams,
        }
      : {
          resolvedStreams: [],
          omittedStreams: resolution.failure.omittedStreams,
          requestedStreams: resolution.failure.requestedStreams,
        }),
    requester: session.requester,
    expiresAt: session.grant_expires_at,
    streamDescriptions: session.stream_descriptions,
    languagePriority: session.language_priority,
    existingGrants: input.store
      ? existingActiveGrantsForClient(
          input.store,
          session.subject_id,
          session.requester.client_id,
          now,
          input.existingGrantInstanceIds,
        )
      : undefined,
  });

  // Draft selections can include a stream that the owner drops later. Keep the
  // text actually returned under this authenticated session, not a re-resolution
  // with default choices. Display IDs are stable in the locked snapshot.
  const shown = review.display_values?.filter(({ id }) =>
    id.startsWith("streams["),
  );
  if (shown?.length) {
    const values = new Map<string, DisplayValueShown>(
      session.reviewed_stream_display_values?.map((row) => [row.id, row]) ?? [],
    );
    for (const row of shown) values.set(row.id, { ...row });
    session.reviewed_stream_display_values = [...values.values()];
  }

  return {
    ok: true,
    result: {
      session_id: session.session_id,
      review,
      expires_at: session.expires_at,
    },
  };
}

/**
 * Approve an authorization: authenticate the owner, then issue.
 *
 * Order is deliberate. Authentication runs before anything else, so an
 * unauthenticated caller cannot learn from the error whether their digest was
 * fresh — a spoofed approval with a perfectly valid digest gets the same
 * `unauthorized` as one with a garbage digest.
 *
 * This function does not mark the session `"approved"` — it only decides
 * whether the review is valid and computes what to issue. The session
 * transitions to `"approved"` only once the caller has durably persisted the
 * grant and its authorization code (see `pdpp-auth.ts`'s approve route). A
 * session marked approved before that write lands would leave a caller whose
 * persistence failed with no way to retry: the session is already terminal
 * (`status !== "pending"` above), so a retry of the same reviewed approval
 * would be rejected as already-decided even though nothing durable exists.
 */
export function approveAuthorization(input: {
  sessions: AuthorizationSessionStore;
  tokens: PdppTokenService;
  sessionId: string;
  ownerToken: string | undefined;
  reviewDigest: string;
  inventory: InstanceInventory;
  /**
   * The owner's instance picks, which must match the ones the review was
   * rendered with. They feed resolution, so they land inside the recomputed
   * digest — a different pick than the owner reviewed fails as stale rather
   * than silently issuing a grant over another instance.
   */
  instanceChoices?: Record<string, string[]>;
  /**
   * The owner's v0.2 narrowing, which must match the narrowing the review was
   * rendered with. Like `instanceChoices`, it feeds resolution and so lands
   * inside the recomputed digest: a narrowing other than the reviewed one
   * fails as stale rather than silently issuing a different grant.
   */
  ownerChoices?: OwnerChoices;
  /**
   * The owner's v0.2 conditions and the standing terms that may cover them.
   * These feed commitment resolution, whose output is a digest field, so a
   * commitment other than the reviewed one fails as stale.
   */
  ownerConditions?: OwnerConditions;
  standingTerms?: RecipientTerms;
  explicitAiTrainingConsent?: boolean;
  now?: Date;
}): ApprovalResult {
  const now = input.now ?? new Date();

  const auth = authenticateOwner(
    input.sessions,
    input.tokens,
    input.sessionId,
    input.ownerToken,
    now,
  );
  if (!auth.ok) return auth;

  const { session } = auth;
  if (session.status !== "pending") {
    return {
      ok: false,
      failure: {
        code: "access_denied",
        message: "authorization session is already decided",
      },
    };
  }

  // The end date was fixed when the app asked, and the review may have sat
  // open past it (a short configured lifetime). Approving would issue access
  // that has already ended, so this is staleness: the owner re-fetches the
  // review, which then carries a fresh end date.
  // The same threshold as the token mint (MIN_ACCESS_REMAINING_MS): access
  // the mint would refuse is not approved. An end that is present but not a
  // valid instant (a restored or damaged session) is refused too, never read
  // as "no end".
  if (
    session.grant_expires_at !== undefined &&
    !grantEndAllowsIssuing(session.grant_expires_at, now.getTime())
  ) {
    return {
      ok: false,
      failure: {
        code: "stale_review",
        message:
          "the access period shown on this review has already ended; review again",
      },
    };
  }

  // spec-core L1228: an owner-dependent failure is explained to the
  // authenticated owner only; the only thing the client ever sees is the
  // `access_denied` the owner's decline produces (deny route).
  if (session.ineligible) {
    return {
      ok: false,
      failure: {
        code: "selection_refused",
        message: session.ineligible.message,
      },
    };
  }

  if (
    requestsFanIn(
      session.request,
      session.snapshot,
      input.instanceChoices,
      input.ownerChoices,
    )
  ) {
    return {
      ok: false,
      failure: {
        code: "unsupported_instance_fan_in",
        message: "Select one connection per stream",
      },
    };
  }

  if (!input.reviewDigest) {
    return {
      ok: false,
      failure: {
        code: "invalid_request",
        message: "review_digest is required",
      },
    };
  }

  const issuance = issueGrant({
    subjectId: session.subject_id,
    request: session.request,
    snapshot: session.snapshot,
    inventory: withInstanceChoices(input.inventory, input.instanceChoices),
    ownerChoices: input.ownerChoices,
    ownerConditions: input.ownerConditions,
    standingTerms: input.standingTerms,
    requester: session.requester,
    approvedReviewDigest: input.reviewDigest,
    previousReviewDisplayValues: session.reviewed_stream_display_values ?? [],
    explicitAiTrainingConsent: input.explicitAiTrainingConsent,
    expiresAt: session.grant_expires_at,
    streamDescriptions: session.stream_descriptions,
    languagePriority: session.language_priority,
    now,
  });

  if (!issuance.ok) {
    // `resolution_failed` at APPROVAL time is staleness, not a bad request.
    // The selection already resolved once — that is how the owner got a review
    // to approve. If it no longer resolves, the world changed underneath them:
    // most commonly a second instance was connected while the consent screen
    // was open, which under §6 means the AS can no longer auto-resolve and the
    // owner has a new choice to make.
    //
    // The distinction is load-bearing for the consent UI: `stale_review` routes
    // to re-fetch and re-render, so the owner sees the new choice and decides
    // again; `invalid_request` routes to "report a bug" and strands them. The
    // canonical §6 drift case must land on the first.
    const code: ApprovalFailureCode =
      issuance.failure.code === "stale_approval" ||
      issuance.failure.code === "resolution_failed"
        ? "stale_review"
        : issuance.failure.code === "ai_training_consent_required"
          ? "ai_training_consent_required"
          : // v0.2 names `access_denied` for a refused issuance: a required
            // stream declined, a required minimum the narrowing cannot meet,
            // or an empty approval. It is not staleness — re-reviewing
            // changes nothing while the same choices stand — and not an
            // invalid request, since the client sent a well-formed one.
            issuance.failure.code === "access_denied"
            ? "selection_refused"
            : issuance.failure.code === "recipient_terms_unsupported"
              ? "recipient_terms_unsupported"
              : "invalid_request";
    return {
      ok: false,
      failure: {
        code,
        message: issuance.failure.message,
        ...(issuance.failure.terminalRefusal && {
          terminalRefusal: issuance.failure.terminalRefusal,
        }),
      },
    };
  }

  return {
    ok: true,
    grant: issuance.grant,
    consentEvidence: issuance.consentEvidence,
  };
}

function requestsFanIn(
  request: SelectionRequest,
  snapshot: DeclarationSnapshot,
  choices: Record<string, string[]> | undefined,
  ownerChoices?: OwnerChoices,
): boolean {
  return expandSelections(request, snapshot).some((stream) => {
    if (streamIsOmitted(request, stream, ownerChoices)) return false;
    const ids = choices?.[stream.name] ?? stream.instance_ids ?? [];
    return new Set(ids).size > 1;
  });
}

/**
 * Deny an authorization. Terminal, and retains no consent evidence — there is
 * nothing the owner consented to, so there is nothing to hold evidence of.
 */
export function denyAuthorization(input: {
  sessions: AuthorizationSessionStore;
  tokens: PdppTokenService;
  sessionId: string;
  ownerToken: string | undefined;
  /**
   * The owner's optional free-text reason for refusing.
   *
   * Retained with the denial, and deliberately NOT forwarded to the client:
   * the OAuth binding answers a denial with `access_denied` and nothing more,
   * so a reason that reached the requester would turn an optional courtesy
   * into a disclosure the owner did not intend. It exists so the owner's own
   * record of the decision says why.
   *
   * A consent surface must not offer a box whose contents are discarded. The
   * parameter exists so the control on the screen is real.
   */
  reason?: string;
  now?: Date;
}): { ok: true } | { ok: false; failure: ApprovalFailure } {
  const now = input.now ?? new Date();
  const auth = authenticateOwner(
    input.sessions,
    input.tokens,
    input.sessionId,
    input.ownerToken,
    now,
  );
  if (!auth.ok) return auth;

  if (auth.session.status !== "pending") {
    return {
      ok: false,
      failure: {
        code: "access_denied",
        message: "authorization session is already decided",
      },
    };
  }

  input.sessions.setStatus(auth.session.session_id, "denied");
  // Trimmed, and only when it carries something: an empty box is not a reason,
  // and retaining "" would make a denial look annotated when it was not.
  const reason = input.reason?.trim();
  if (reason) {
    input.sessions.setDenialReason(auth.session.session_id, reason);
  }
  return { ok: true };
}
