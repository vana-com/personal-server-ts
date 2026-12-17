/**
 * PDPP grant-bound token issuance, introspection, and revocation (§8, §9 AS
 * items 8–10, 18–20; delivery scope §2).
 *
 * This module is the single token-validation authority. The RS resolves every
 * request through `resolveToken` and enforces only from the result — §8 is
 * explicit that the separated RS must not make a second AS lookup while
 * handling a request, and that a co-located RS may use a local equivalent.
 * `resolveToken` is that local equivalent, and `introspect` is the same
 * decision rendered onto the RFC 7662 wire shape. They share one code path so
 * the two deployments cannot drift apart.
 *
 * Revocation is immediate here by construction: resolution reads current store
 * state on every call rather than trusting a cached decision, so a revoked
 * grant reports `active: false` on the very next call. The 60-second bound in
 * §8 is the RS's positive-result cache, not slack in the AS.
 */

import { grantEndAllowsIssuing, grantEndHasPassed } from "./grant-end.js";
import { verifyCodeVerifier } from "./pkce.js";
import {
  hashToken,
  newOpaqueToken,
  translateGrantInstances,
  type PdppAuthStore,
  type StoredGrant,
} from "./auth-state.js";
import {
  isV02Grant,
  grantUsesLockedRules,
  PDPP_DATA_ACCESS_TYPE_CANDIDATE,
  PDPP_GRANT_VERSION_CANDIDATE,
  hasUnsupportedGrantMajor,
  isRequiredFieldsFault,
  isSupportedPersistedGrant,
  PDPP_DATA_ACCESS_TYPE,
  PDPP_DATA_ACCESS_TYPE_V02,
  type AccessMode,
  type Grant,
  type InactiveReason,
  type PdppAuthorizationDetail,
  type PdppAuthorizationEntry,
  type PdppIntrospectionResponse,
  type PdppTokenContext,
} from "./types.js";

/** Default client access-token lifetime. Short: the refresh path renews it. */
export const DEFAULT_ACCESS_TOKEN_TTL_SECONDS = 60 * 60;

/** How long an authorization code stays redeemable. RFC 6749 §4.1.2 suggests <=10 min. */
export const AUTHORIZATION_CODE_TTL_SECONDS = 60;

export interface TokenIssuanceResult {
  access_token: string;
  token_type: "Bearer";
  expires_in: number;
  /** Present only for continuous grants (§9 AS item 20). */
  refresh_token?: string;
  /** Echoed so a client can bind its own state to the grant. */
  grant_id: string;
  /**
   * The approved RFC 9396 detail, as granted. RFC 9396 §7 requires the token
   * response to return `authorization_details` as granted by the resource
   * owner and assigned to the access token — the same projection introspection
   * carries.
   *
   * One element per covered grant, each in its own revision's shape: a v0.1
   * grant yields the v0.1 projection, a v0.2 grant yields `{ type, grant }`
   * with the complete grant. v0.2 forbids a lossy summary, and the v0.1
   * projection is one, so the two cannot share a shape.
   */
  authorization_details: PdppAuthorizationEntry[];
}

export type TokenFailureCode =
  | "invalid_grant"
  | "invalid_request"
  /** AS item 44 / L1825: the history is not current; the AS issues nothing. */
  | "temporarily_unavailable";

const HISTORY_UNAVAILABLE: TokenFailure = {
  code: "temporarily_unavailable",
  message:
    "the authorization history cannot be established as current; no token is issued until it is",
};

export interface TokenFailure {
  code: TokenFailureCode;
  message: string;
}

export type TokenResult =
  | { ok: true; issued: TokenIssuanceResult }
  | { ok: false; failure: TokenFailure };

/**
 * Whether a grant may carry a refresh token.
 *
 * §9 AS item 20: refresh tokens are issued only for `continuous` grants, or
 * for a grant package only when *every* child grant is continuous. A
 * single-use grant with a refresh token would be a contradiction — the grant
 * is consumed at first issuance, so there is nothing left to refresh into.
 */
export function mayIssueRefreshToken(accessModes: AccessMode[]): boolean {
  return accessModes.length > 0 && accessModes.every((m) => m === "continuous");
}

/**
 * True when the grant has no valid end to issue against: the end (in the
 * grant document or the stored column) is not a valid instant, or fewer than
 * MIN_ACCESS_REMAINING_MS remain.
 */
function endTooNear(stored: StoredGrant, now: Date): boolean {
  return (
    !grantEndAllowsIssuing(stored.grant.expires_at, now.getTime()) ||
    !grantEndAllowsIssuing(stored.expiresAt, now.getTime())
  );
}

function grantInactiveReason(
  store: PdppAuthStore,
  stored: StoredGrant,
  now: Date,
): InactiveReason | null {
  // AS item 21: a grant persisted under the pre-lock rules is unsupported
  // state. Every issuance, refresh and introspection path asks here, so a
  // pre-lock code or refresh token redeems to `invalid_grant`, not to a token
  // that is dead on arrival.
  if (hasUnsupportedGrantMajor(stored.grant?.version))
    return "unsupported_version";
  if (!isSupportedPersistedGrant(stored.grant))
    // Core 2010: a grant whose required_fields fail the floor checks is an
    // invalid grant (403), not a pre-lock one needing fresh consent.
    return isRequiredFieldsFault(stored.grant)
      ? "grant_invalid"
      : "unsupported_legacy_shape";
  // Consent evidence and pairwise bindings are part of the persisted state a
  // reader must be able to interpret (spec-core §7 Version layering).
  if (!store.persistedBindingsReadable(stored))
    return "unsupported_legacy_shape";
  const status = store.grantStatus(stored, now);
  if (status === "revoked") return "grant_revoked";
  if (status === "expired") return "grant_expired";
  return null;
}

function inactiveGrantMessage(reason: InactiveReason): string {
  if (reason === "grant_revoked") return "grant is revoked";
  if (reason === "unsupported_version") return "grant version is not supported";
  if (reason === "grant_invalid")
    return "grant required_fields are not a unique list within its fields";
  if (reason === "unsupported_legacy_shape")
    return "grant predates PDPP Core v0.1.0; fresh consent is required";
  return "grant is expired";
}

/**
 * The owner's current connections within an owner token's scope: each stored
 * instance with the source it belongs to. Supplied by the host that holds the
 * connection inventory; the token service has none of its own.
 */
export type OwnerInstanceScopeResolver = (scope: {
  subjectId: string;
  sourceId?: string;
  instanceIds?: string[];
}) => Array<{ source_id: string; instance: string }>;

export interface PdppTokenServiceOptions {
  accessTokenTtlSeconds?: number;
  /** The AS clock. Tests control it (spec-core §9 held-data cases). */
  clock?: () => Date;
}

export class PdppTokenService {
  private readonly accessTtl: number;
  readonly clock: () => Date;
  /**
   * Set by the host once its connection inventory exists. Without it an owner
   * introspection carries no `pdpp_instance_bindings`.
   */
  ownerInstanceScope?: OwnerInstanceScopeResolver;

  constructor(
    private readonly store: PdppAuthStore,
    options: PdppTokenServiceOptions = {},
  ) {
    this.accessTtl =
      options.accessTokenTtlSeconds ?? DEFAULT_ACCESS_TOKEN_TTL_SECONDS;
    this.clock = options.clock ?? (() => new Date());
  }

  /**
   * Issue the first client token for a grant, redeeming an authorization code.
   *
   * The code is consumed atomically before anything else happens (§9 AS item
   * 19) and a single-use grant is consumed atomically with the token insert
   * (§9 AS item 10). Both preconditions live in SQL WHERE clauses, so a
   * concurrent duplicate redemption loses the race rather than double-issuing.
   */
  redeemAuthorizationCode(input: {
    code: string;
    clientId: string;
    redirectUri: string;
    /** RFC 7636 verifier. Required when the code was issued with a challenge. */
    codeVerifier?: string;
    now?: Date;
  }): TokenResult {
    const now = input.now ?? this.clock();
    // AS item 44 / L1825 (case D1a): no code exchange from a history that
    // may omit a terminal event. Checked before the code is touched, so the
    // code is not burned by a refusal the client did not cause.
    if (!this.store.history.isCurrent()) {
      return { ok: false, failure: HISTORY_UNAVAILABLE };
    }

    // A grant with too little time left is refused before the code is burned
    // or any state changes, so the refusal costs the client nothing.
    const pending = this.store.peekAuthCode(input.code, now);
    const pendingGrant = pending ? this.store.getGrant(pending.grantId) : null;
    if (pendingGrant && endTooNear(pendingGrant, now)) {
      return {
        ok: false,
        failure: { code: "invalid_grant", message: "grant is expired" },
      };
    }

    const record = this.store.consumeAuthCode(input.code, now);
    if (!record) {
      // Unknown, expired, or already redeemed — deliberately one answer, so a
      // replay cannot be distinguished from a bad code.
      return {
        ok: false,
        failure: {
          code: "invalid_grant",
          message:
            "authorization code is invalid, expired, or already redeemed",
        },
      };
    }

    // RFC 6749 §4.1.3: the client and redirect_uri must match the ones the
    // code was issued to. The code is already burned at this point, which is
    // correct — a mismatched redemption attempt must not leave it redeemable.
    if (record.clientId !== input.clientId) {
      return {
        ok: false,
        failure: {
          code: "invalid_grant",
          message: "authorization code was not issued to this client",
        },
      };
    }
    if (record.redirectUri !== input.redirectUri) {
      return {
        ok: false,
        failure: {
          code: "invalid_grant",
          message: "redirect_uri does not match the authorization request",
        },
      };
    }

    // RFC 7636 §4.6. Checked after the code is burned, like the client and
    // redirect checks above: an attacker who intercepted the code must not be
    // able to probe verifiers against a code that stays alive between guesses.
    // One wrong verifier costs them the code.
    const pkceFailure = verifyCodeVerifier(
      input.codeVerifier,
      record.codeChallenge,
      record.codeChallengeMethod,
    );
    if (pkceFailure) {
      return {
        ok: false,
        failure: { code: "invalid_grant", message: pkceFailure.message },
      };
    }

    const stored = this.store.getGrant(record.grantId);
    if (!stored) {
      return {
        ok: false,
        failure: { code: "invalid_grant", message: "grant not found" },
      };
    }

    const inactive = grantInactiveReason(this.store, stored, now);
    if (inactive) {
      return {
        ok: false,
        failure: {
          code: "invalid_grant",
          message: inactiveGrantMessage(inactive),
        },
      };
    }

    return this.mintForGrant(stored, now);
  }

  /**
   * Rotate a refresh token within its family.
   *
   * Reuse of a superseded token revokes the family and every family-linked
   * access token inside `rotateRefreshToken`, then this returns
   * `invalid_grant`, which is what §9 AS item 20 requires: reject the reuse
   * and require fresh authorization.
   */
  refresh(input: { refreshToken: string; now?: Date }): TokenResult {
    const now = input.now ?? this.clock();
    // AS item 44 / L1825 (case D1a): no refresh exchange, and no rotation,
    // from a history that may omit a terminal event.
    if (!this.store.history.isCurrent()) {
      return { ok: false, failure: HISTORY_UNAVAILABLE };
    }
    // Check the grant's shape BEFORE rotating: a refused exchange must not
    // supersede the presented token or record an event (spec-core §7).
    const filed = this.store.peekRefreshToken(input.refreshToken);
    if (filed) {
      const filedGrant = filed.grantId
        ? this.store.getGrant(filed.grantId)
        : null;
      if (!filed.linked) {
        // Missing or foreign family: no rotation and no token; the client
        // goes through consent again (spec-core §7 Version layering).
        return {
          ok: false,
          failure: {
            code: "invalid_grant",
            message: inactiveGrantMessage("unsupported_legacy_shape"),
          },
        };
      }
      if (!filedGrant) {
        return {
          ok: false,
          failure: { code: "invalid_grant", message: "grant not found" },
        };
      }
      // Too little time left: refused before the family is rotated, so the
      // refresh token is not burned by the refusal.
      if (endTooNear(filedGrant, now)) {
        return {
          ok: false,
          failure: { code: "invalid_grant", message: "grant is expired" },
        };
      }
      const filedInactive = grantInactiveReason(this.store, filedGrant, now);
      if (filedInactive) {
        return {
          ok: false,
          failure: {
            code: "invalid_grant",
            message: inactiveGrantMessage(filedInactive),
          },
        };
      }
    }
    const rotation = this.store.rotateRefreshToken(input.refreshToken, now);

    if (!rotation.ok) {
      return {
        ok: false,
        failure: {
          code: "invalid_grant",
          message:
            rotation.reason === "reuse_detected"
              ? "refresh token reuse detected; the token family has been revoked and fresh authorization is required"
              : "refresh token is unknown or its family is revoked",
        },
      };
    }

    const stored = this.store.getGrant(rotation.grantId);
    if (!stored) {
      return {
        ok: false,
        failure: { code: "invalid_grant", message: "grant not found" },
      };
    }

    const inactive = grantInactiveReason(this.store, stored, now);
    if (inactive) {
      return {
        ok: false,
        failure: {
          code: "invalid_grant",
          message: inactiveGrantMessage(inactive),
        },
      };
    }

    return this.mintForGrant(stored, now, rotation.familyId);
  }

  /**
   * Mint an access token (and, for continuous grants, a refresh token) bound
   * to a grant.
   *
   * `existingFamilyId` carries a rotation into the same family so reuse
   * detection keeps working across the whole chain; a first issuance creates
   * the family.
   */
  private mintForGrant(
    stored: StoredGrant,
    now: Date,
    existingFamilyId?: string,
  ): TokenResult {
    const { grant } = stored;
    // AS item 40 / L1593: a token response returning the grant is a positive
    // assessment, so none is returned while an erasure instruction applies.
    // An effective instruction always ends the grant (L1612), so this is a
    // second line of defence behind grantInactiveReason.
    const instruction = this.store.lifecycle.getInstruction(grant.grant_id);
    if (instruction?.effectiveAt) {
      return {
        ok: false,
        failure: { code: "invalid_grant", message: "grant is revoked" },
      };
    }
    // A token response reports whole seconds in `expires_in`. With under one
    // second left on the grant that figure would be 0, and rounding it up to 1
    // would claim a second the grant does not have. Nothing useful can be done
    // with a token that short, so refuse before any state changes (a refresh
    // family, a consumed single-use grant) and report the grant as expired.
    if (endTooNear(stored, now)) {
      return {
        ok: false,
        failure: { code: "invalid_grant", message: "grant is expired" },
      };
    }
    const continuous = mayIssueRefreshToken([grant.access_mode]);

    let familyId: string | null = existingFamilyId ?? null;
    if (continuous && familyId === null) {
      familyId = this.store.createRefreshFamily(grant.grant_id);
    }

    const accessToken = newOpaqueToken("pdpp_at");
    // A token must never outlive the grant it is bound to. Clamping here means
    // the RS's `min(token_exp, 60s)` cache bound can never extend access past
    // grant expiry either.
    const ttlExpiry = new Date(now.getTime() + this.accessTtl * 1000);
    // endTooNear above refused an end that is not a valid instant.
    const grantExpiry = grant.expires_at ? new Date(grant.expires_at) : null;
    const effectiveExpiry =
      grantExpiry && grantExpiry < ttlExpiry ? grantExpiry : ttlExpiry;

    const issued = this.store.issueAccessToken({
      token: accessToken,
      grantId: grant.grant_id,
      subjectId: stored.subjectId,
      clientId: grant.client.client_id,
      tokenKind: "client",
      familyId,
      expiresAt: effectiveExpiry.toISOString(),
      // A single-use grant is consumed exactly at first client-token issuance.
      // A rotation is never a first issuance, so it never re-consumes.
      consumeSingleUse:
        grant.access_mode === "single_use" && existingFamilyId === undefined,
      now,
    });

    if (!issued) {
      return {
        ok: false,
        failure: {
          code: "invalid_grant",
          message:
            "single_use grant has already been consumed; no further access tokens may be issued against it",
        },
      };
    }

    // At least one second remains (checked above), so this is never 0.
    const expiresIn = Math.floor(
      (effectiveExpiry.getTime() - now.getTime()) / 1000,
    );

    let refreshToken: string | undefined;
    if (continuous && familyId) {
      refreshToken = newOpaqueToken("pdpp_rt");
      this.store.insertRefreshToken(refreshToken, familyId, now);
    }

    return {
      ok: true,
      issued: {
        access_token: accessToken,
        token_type: "Bearer",
        expires_in: expiresIn,
        ...(refreshToken && { refresh_token: refreshToken }),
        grant_id: grant.grant_id,
        // AS item 29: the client's document carries its pairwise handles.
        authorization_details: [
          toAuthorizationEntry(this.store.clientGrantView(stored)),
        ],
      },
    };
  }

  /**
   * The single shared token-validation path (§8 "Grant enforcement").
   *
   * Reads live store state every call. That is what makes revocation immediate
   * in introspection (§9 AS item 8) — there is no AS-side cache to invalidate.
   */
  resolveToken(
    accessToken: string,
    now: Date = this.clock(),
  ): PdppTokenContext {
    const record = this.store.getAccessToken(accessToken);
    if (!record) {
      return { active: false, inactiveReason: "unknown" };
    }
    // §8 "Token kind extensibility": a kind this reader does not define is
    // neither an owner nor a client token and is unauthorized for every
    // operation. The store only writes `owner` and `client`; a stored value
    // outside them comes from a store written by a build that defines more
    // kinds, and falling through to the client branch would serve it.
    if (record.tokenKind !== "owner" && record.tokenKind !== "client") {
      return { active: false, inactiveReason: "unknown" };
    }
    // AS item 44 / L1825: while the history is not current, no client token
    // resolves active — not at the RS, not in introspection. "unknown" keeps
    // the RS answer a plain 401 rather than a claim about the grant. Owner
    // tokens carry no grant and still resolve, so the owner can act (L1827).
    if (record.tokenKind === "client" && !this.store.history.isCurrent()) {
      return { active: false, inactiveReason: "unknown" };
    }

    // Grant state is checked BEFORE the token's own revocation flag, because
    // revoking a grant also marks its linked tokens revoked. Checking the
    // token first would report `revoked` for what is really a grant
    // revocation, and the RS keys 401 `grant_revoked` off this exact reason
    // (§2 revocation propagation) — it would return the wrong error.
    if (record.tokenKind === "client" && record.grantId) {
      const stored = this.store.getGrant(record.grantId);
      if (!stored) {
        return { active: false, inactiveReason: "unknown" };
      }
      const grantInactive = grantInactiveReason(this.store, stored, now);
      if (
        !grantInactive &&
        !this.store.accessTokenFamilyLinked(record, stored.grant)
      ) {
        // Unlinked or foreign family: the grant needs fresh consent.
        return { active: false, inactiveReason: "unsupported_legacy_shape" };
      }
      if (grantInactive) {
        return { active: false, inactiveReason: grantInactive };
      }
    }

    if (record.revokedAt) {
      return { active: false, inactiveReason: "revoked" };
    }

    if (grantEndHasPassed(record.expiresAt, now.getTime())) {
      return { active: false, inactiveReason: "expired" };
    }

    // A token minted into a family that was later burned by reuse detection is
    // dead even if its own row was not individually marked — belt and braces
    // against a token inserted concurrently with the family revocation.
    if (record.familyId && this.store.isFamilyRevoked(record.familyId)) {
      return { active: false, inactiveReason: "revoked" };
    }

    if (record.tokenKind === "owner") {
      // An owner token carries no grant. The RS derives subject scope from
      // `subjectId` and must not synthesize a grant for it (§8).
      return {
        active: true,
        tokenKind: "owner",
        subjectId: record.subjectId,
        ...(record.ownerSourceId && { sourceId: record.ownerSourceId }),
        ...(record.ownerInstanceIds && {
          instanceIds: record.ownerInstanceIds,
        }),
        ...(record.expiresAt && { expiresAt: record.expiresAt }),
      };
    }

    if (!record.grantId) {
      // A client token with no grant link is unusable by definition.
      return { active: false, inactiveReason: "unknown" };
    }

    const stored = this.store.getGrant(record.grantId);
    if (!stored) {
      return { active: false, inactiveReason: "unknown" };
    }

    const inactive = grantInactiveReason(this.store, stored, now);
    if (inactive) {
      // grant_revoked is the reason the RS turns into 401 grant_revoked.
      return { active: false, inactiveReason: inactive };
    }
    const handles = this.store.clientInstanceHandles(stored);

    return {
      active: true,
      tokenKind: "client",
      subjectId: stored.subjectId,
      grant: stored.grant,
      clientId: stored.grant.client.client_id,
      ...(record.expiresAt && { expiresAt: record.expiresAt }),
      ...(handles && { clientInstanceHandles: handles }),
    };
  }

  /**
   * RFC 7662 introspection.
   *
   * An inactive token yields exactly `{ active: false }`. RFC 7662 §2.2 is
   * clear that the response must not distinguish revoked from expired from
   * never-issued — the reason stays internal (`resolveToken`) for the
   * co-located RS, which needs it to pick 401 `grant_revoked`.
   */
  introspect(
    accessToken: string,
    now: Date = this.clock(),
  ): PdppIntrospectionResponse {
    const context = this.resolveToken(accessToken, now);
    if (!context.active) {
      return { active: false };
    }

    const base: PdppIntrospectionResponse = {
      active: true,
      pdpp_token_kind: context.tokenKind,
      subject_id: context.subjectId,
      ...(context.sourceId && { source_id: context.sourceId }),
      ...(context.instanceIds && { instance_ids: context.instanceIds }),
      ...(context.expiresAt && {
        exp: Math.floor(Date.parse(context.expiresAt) / 1000),
      }),
    };

    if (context.tokenKind === "owner") {
      // spec-core §8 (L2014): an owner context carries bindings too. An owner
      // holds the stored instance ids themselves as its handles, so each
      // binding maps an instance to itself under its source.
      const scope = this.ownerInstanceScope?.({
        subjectId: context.subjectId!,
        sourceId: context.sourceId,
        instanceIds: context.instanceIds,
      });
      return scope
        ? {
            ...base,
            pdpp_instance_bindings: scope.map((entry) => ({
              source_id: entry.source_id,
              instance_id: entry.instance,
              rs_instance: entry.instance,
            })),
          }
        : base;
    }
    if (!context.grant) {
      return base;
    }

    // The grant as its client holds it (pairwise handles), and the RS-only
    // bindings from each handle to the stored instance (spec-core §8, L2002).
    const handles = context.clientInstanceHandles;
    const clientGrant = handles
      ? translateGrantInstances(context.grant, handles)
      : context.grant;
    return {
      ...base,
      grant_id: context.grant.grant_id,
      client_id: context.grant.client.client_id,
      // The complete resolved enforcement context, in one response (§9 item 18).
      authorization_details: [toAuthorizationEntry(clientGrant)],
      pdpp_instance_bindings: context.grant.streams.flatMap((stream) =>
        stream.instance_ids.map((instance) => ({
          source_id: context.grant!.source.id,
          stream: stream.name,
          instance_id: handles?.[instance] ?? instance,
          rs_instance: instance,
        })),
      ),
    };
  }

  /** Revoke a grant and every linked token family. Immediate (§2, §9 item 8). */
  revokeGrant(grantId: string, now: Date = this.clock()): boolean {
    return this.store.revokeGrant(grantId, now);
  }

  /**
   * Issue an owner token for a subject.
   *
   * An owner token carries no grant (§8 "Authentication"): it scopes to a
   * single subject's data store, and the RS derives subject scope from it
   * rather than synthesizing a grant. It is also what authenticates a consent
   * decision — see `approval.ts` for why the AS requires this rather than
   * trusting the consent UI's affiliation.
   *
   * How the owner *obtains* this token is out of scope for Core; this build
   * mints it from the already-authenticated owner session paths.
   */
  issueOwnerToken(input: {
    subjectId: string;
    sourceId?: string;
    instanceIds?: string[];
    ttlSeconds?: number;
    now?: Date;
  }): { access_token: string; token_type: "Bearer"; expires_in: number } {
    const now = input.now ?? this.clock();
    const ttl = input.ttlSeconds ?? this.accessTtl;
    const token = newOpaqueToken("pdpp_ot");
    const expiresAt = new Date(now.getTime() + ttl * 1000);

    this.store.issueAccessToken({
      token,
      grantId: null,
      subjectId: input.subjectId,
      clientId: null,
      tokenKind: "owner",
      ownerSourceId: input.sourceId,
      ownerInstanceIds: input.instanceIds,
      expiresAt: expiresAt.toISOString(),
      consumeSingleUse: false,
      now,
    });

    return { access_token: token, token_type: "Bearer", expires_in: ttl };
  }

  /**
   * RFC 7009 client-initiated revocation (AS item 25, spec-core L2777-L2789).
   *
   * Semantics fixed by L2777:
   *   - a refresh token, current or superseded, ends every grant its family
   *     covers, with every access token issued under them;
   *   - an access token ends itself, and ends its grant only when no
   *     refresh-token family covers it.
   *
   * `pdpp_disposition` is recorded only with current client authentication
   * (L2785): an active access token covering the grant, or the current
   * (not superseded, family live) refresh token — presented as the revoked
   * token itself or as a bearer. Without it the grants still end and nothing
   * is recorded. Revocation and record commit in one transaction before the
   * route acknowledges (AS item 44).
   *
   * An unknown token is not an error (RFC 7009 §2.2). A token issued to a
   * different client is refused (RFC 7009 §2.1).
   */
  revokeClientToken(input: {
    token: string;
    clientId: string;
    tokenTypeHint?: string;
    disposition?: "keep" | "delete";
    reportedAt?: string;
    /** A bearer the request carried as extra current client authentication. */
    bearer?: string;
    /**
     * The route verified the client's secret (confidential client). That is
     * current client authentication whatever state the target token is in,
     * so a superseded refresh token still carries a disposition (L2541).
     */
    clientAuthenticated?: boolean;
    now?: Date;
  }):
    | { ok: true; endedGrants: string[]; dispositionRecorded: boolean }
    | {
        ok: false;
        code:
          "unauthorized_client" | "invalid_request" | "temporarily_unavailable";
        message: string;
      } {
    const now = input.now ?? this.clock();
    // AS item 44: client revocation authenticates a write (a disposition)
    // and changes ordered state, so it waits for a current history.
    if (!this.store.history.isCurrent()) {
      return {
        ok: false,
        code: "temporarily_unavailable",
        message: HISTORY_UNAVAILABLE.message,
      };
    }
    // A lifecycle recovery token (L1802) is revocable like any access token
    // it issued; revoking it ends no grant.
    const recovery = this.store.lifecycle.getRecoveryToken(
      hashToken(input.token),
    );
    if (recovery) {
      if (recovery.clientId === input.clientId) {
        this.store.commit(
          () =>
            this.store.lifecycle.revokeRecoveryToken(
              hashToken(input.token),
              now.toISOString(),
            ),
          now,
        );
      }
      return { ok: true, endedGrants: [], dispositionRecorded: false };
    }
    const lookups =
      input.tokenTypeHint === "refresh_token"
        ? (["refresh", "access"] as const)
        : (["access", "refresh"] as const);

    let grantId: string | null = null;
    let credential: "access_token" | "refresh_token" | null = null;
    let current = false;
    let accessTokenOnly: string | undefined;
    for (const kind of lookups) {
      if (kind === "access") {
        const record = this.store.getAccessToken(input.token);
        if (!record) continue;
        // A token that is not this client's is treated exactly like an
        // unknown one: no effect and the same empty 200 (RFC 7009 §2.2).
        // `client_id` is not authenticated here, so a distinct refusal would
        // only let a token holder probe which client a token belongs to.
        if (
          record.tokenKind !== "client" ||
          record.clientId !== input.clientId ||
          !record.grantId
        )
          return { ok: true, endedGrants: [], dispositionRecorded: false };
        grantId = record.grantId;
        credential = "access_token";
        current = this.resolveToken(input.token, now).active;
        if (this.store.refreshFamilyCovers(record.grantId))
          accessTokenOnly = input.token;
        break;
      }
      const refresh = this.store.inspectRefreshToken(input.token);
      if (!refresh) continue;
      const stored = this.store.getGrant(refresh.grantId);
      if (!stored || stored.clientId !== input.clientId)
        return { ok: true, endedGrants: [], dispositionRecorded: false };
      grantId = refresh.grantId;
      credential = "refresh_token";
      // A family without persisted bearer linkage is refused at refresh and
      // needs fresh consent (spec-core L1477, AS item 21); its token is not
      // current client authentication either, so it ends the grant but
      // records no disposition.
      current =
        !refresh.superseded &&
        !refresh.familyRevoked &&
        this.store.peekRefreshToken(input.token)?.linked === true &&
        grantInactiveReason(this.store, stored, now) === null;
      break;
    }
    if (grantId === null || credential === null)
      // RFC 7009 §2.2: an invalid token is not an error.
      return { ok: true, endedGrants: [], dispositionRecorded: false };

    if (input.clientAuthenticated === true) current = true;
    if (!current && input.bearer !== undefined) {
      const bearer = this.resolveToken(input.bearer, now);
      current =
        bearer.active &&
        bearer.tokenKind === "client" &&
        bearer.clientId === input.clientId &&
        bearer.grant?.grant_id === grantId;
    }

    // An access-token revocation that a live refresh family covers ends no
    // grant, so a conveyed disposition has no ending to ride on (L2785 scopes
    // it to the grants a revoked family covers). The token is still ended
    // (L2777 "MUST end that token") and nothing is recorded, which the result
    // reports as `dispositionRecorded: false` (L2785: "Without it, the AS
    // still ends the grants but records no disposition").
    const endedGrants = accessTokenOnly !== undefined ? [] : [grantId];
    const record =
      input.disposition !== undefined &&
      current &&
      accessTokenOnly === undefined;
    const ended = this.store.revokeForClient({
      endGrants: endedGrants,
      ...(accessTokenOnly !== undefined && { accessTokenOnly }),
      ...(record && {
        disposition: {
          value: input.disposition!,
          ...(input.reportedAt !== undefined && {
            reportedAt: input.reportedAt,
          }),
          clientId: input.clientId,
          credential,
          scope: [grantId],
        },
      }),
      now,
    });
    // Report only grants this request actually ended (an already revoked or
    // expired grant keeps its own ending, L2785).
    return { ok: true, endedGrants: ended, dispositionRecorded: record };
  }

  /** Revoke a single access token without touching its grant. */
  revokeAccessToken(token: string, now: Date = this.clock()): boolean {
    return this.store.revokeAccessToken(token, now);
  }
}

/**
 * Project a grant onto the RFC 9396 detail the introspection response carries.
 *
 * Note what is absent: `client_claims` and `retention` are not enforcement
 * fields. §6 keeps claims outside introspection rights and RS enforcement
 * entirely; retention is a policy commitment PDPP does not technically
 * enforce, so including it would invite an RS to act on it.
 */
/**
 * Project a grant onto the `authorization_details` element for *its own*
 * revision.
 *
 * v0.1 gets the narrow enforcement projection below, unchanged. v0.2 gets
 * `{ type, grant }` carrying the complete immutable grant, because v0.2 makes
 * the result the client's source of truth and forbids substituting the
 * original selection request or a lossy summary — and the v0.1 projection is
 * precisely a lossy summary. It drops `retention`, `expires_at`, the resolved
 * client identity, and the requested-vs-approved record, so a v0.2 client
 * receiving it could not tell a narrowed grant from an unnarrowed one.
 *
 * Branching on the grant rather than on a caller-supplied flag is what keeps
 * the two revisions from drifting: the same function serves the token response
 * and introspection, so a client and an authenticated RS cannot be handed
 * different facts about one grant.
 */
export function toAuthorizationEntry(grant: Grant): PdppAuthorizationEntry {
  if (isV02Grant(grant)) {
    return { type: PDPP_DATA_ACCESS_TYPE_V02, grant };
  }
  // AS item 32 / spec-core L1415: "Each element MUST contain `type` equal to
  // `https://pdpp.dev/data-access` and `grant` containing the complete
  // immutable grant [...]. The AS MUST NOT substitute the original selection
  // request or a lossy summary." The same element serves the token response
  // (code and refresh) and introspection, so client and RS see one fact set.
  if (grantUsesLockedRules(grant)) {
    return {
      type:
        grant.version === PDPP_GRANT_VERSION_CANDIDATE
          ? PDPP_DATA_ACCESS_TYPE_CANDIDATE
          : PDPP_DATA_ACCESS_TYPE,
      grant,
    };
  }
  // Pre-lock grants never reach here: they resolve inactive (AS item 21).
  return toAuthorizationDetail(grant);
}

export function toAuthorizationDetail(grant: Grant): PdppAuthorizationDetail {
  return {
    type:
      grant.version === PDPP_GRANT_VERSION_CANDIDATE
        ? PDPP_DATA_ACCESS_TYPE_CANDIDATE
        : PDPP_DATA_ACCESS_TYPE,
    source: grant.source,
    purpose_code: grant.purpose_code,
    ...(grant.purpose_description && {
      purpose_description: grant.purpose_description,
    }),
    access_mode: grant.access_mode,
    streams: grant.streams,
  };
}
