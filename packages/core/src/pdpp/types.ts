import type { TimeType } from "./time.js";
import type { LanguageMap } from "./language.js";

/**
 * PDPP Core v0.1.0 authorization types.
 *
 * These mirror the normative field tables in PDPP Core §6 (Selection Request)
 * and §7 (Grant). Where this file and the spec disagree, the spec wins — §7
 * says so explicitly about its own TypeScript mirror.
 *
 * The PDPP grant model is deliberately separate from the Vana chain grant in
 * `../grants/`. That one is an EIP-712 payload binding a builder address to
 * dot-scopes; this one is an RFC 9396 consent artifact binding an OAuth client
 * to declaration-resolved streams. They are different authorities over
 * different data and must not be conflated.
 */

/** The RFC 9396 `type` value that marks an authorization detail as PDPP. */
export const PDPP_DATA_ACCESS_TYPE = "https://pdpp.dev/data-access";

/**
 * The v0.2 RFC 9396 `type`.
 *
 * v0.2 is deliberately a *separate* detail type rather than a compatible
 * extension of v0.1. The revision changes authorization resolution (explicit
 * minima) and disclosed-record semantics (a schema's `required` array is no
 * longer a consent floor), so the two are not wire-compatible: the same
 * request body resolves to a different grant under each. An AS implementing
 * both MUST resolve each under its own revision, which is why every rule below
 * branches on this constant rather than on the presence of a v0.2-only member.
 *
 * A client MUST NOT retry a rejected v0.2 request under the v0.1 type without
 * a new authorization decision; nothing here silently downgrades one.
 */
export const PDPP_DATA_ACCESS_TYPE_V02 = "https://pdpp.dev/data-access/0.2";

/** Explicit development profile of the unlocked Core candidate; stable stays default. */
export const PDPP_DATA_ACCESS_TYPE_CANDIDATE =
  "https://pdpp.dev/data-access/candidate-0.1.0";
export const PDPP_GRANT_VERSION_CANDIDATE = "0.1.0-candidate";

/** The v0.1 grant schema version. */
export const PDPP_GRANT_VERSION = "0.1.0";

/** The v0.2 grant schema version, issued for `PDPP_DATA_ACCESS_TYPE_V02`. */
export const PDPP_GRANT_VERSION_V02 = "0.2.0";

/**
 * The one purpose code Core gives a protocol-level consent requirement
 * (§6 "AI training consent"). Every other code is a structured policy
 * declaration the AS displays but does not gate on.
 */
export const AI_TRAINING_PURPOSE = "https://pdpp.dev/purpose/ai_training";

export type AccessMode = "single_use" | "continuous";

/**
 * Provenance class. A selection request never carries this — the AS derives it
 * from the declaration it accepted for `source.id` (§6 "Source kinds").
 */
export type SourceKind = "connector" | "provider_native";

/** RFC 7591-aligned inline client metadata, minus the redundant `client_` prefix. */
export interface ClientDisplay {
  name: string;
  uri?: string;
  logo_uri?: string;
  policy_uri?: string;
  tos_uri?: string;
}

// ---------------------------------------------------------------------------
// Selection request (§6)
// ---------------------------------------------------------------------------

export interface TimeRange {
  /** Inclusive lower bound (>=). */
  since?: string;
  /** Exclusive upper bound (<). */
  until?: string;
}

/**
 * A v0.2 explicit authorization minimum: the floor below which the owner's
 * narrowing cannot go without failing issuance for this stream.
 *
 * This describes *permission*, never data. A satisfied minimum says the grant
 * permits those fields and that window; it asserts nothing about whether
 * records exist in it, how fresh they are, or whether they suit the client's
 * task. The client evaluates application sufficiency separately.
 */
export interface StreamMinimum {
  /** Non-empty; declared top-level field names drawn from the expanded request. */
  fields?: string[];
  /** Both bounds finite, `since < until`; must sit inside the requested window. */
  time_range?: { since: string; until: string };
}

export interface StreamRequest {
  /** Stream name, or `*` for every stream in the retained declaration. */
  name: string;
  /** `required` (default) or `optional`; optional streams become owner choices. */
  necessity?: "required" | "optional";
  instance_ids?: string[];
  time_range?: TimeRange;
  /** Named AS view. Mutually exclusive with `fields`. */
  view?: string;
  /** Field allowlist, top-level names only. Mutually exclusive with `view`. */
  fields?: string[];
  /** Canonical key strings for specific records. */
  resources?: string[];
  /**
   * v0.2 only. The AS recognizes exactly `fields` and `time_range` here and
   * rejects anything else — an unknown member would otherwise read as a
   * satisfied condition the client believes it imposed.
   */
  minimum?: StreamMinimum;
}

/**
 * Client-authored, unverifiable statements about this specific request.
 * Request-scoped, not entity-scoped. These never enter the resolved grant.
 */
export interface ClientClaims {
  commitments?: string[];
}

export interface Retention {
  /** ISO 8601 duration. */
  max_duration: string;
  /** `archive` is not supported in v0.1. */
  on_expiry: "delete" | "anonymize";
}

/**
 * Standing terms the recipient has already authorized, as the AS knows them.
 *
 * v0.2 draws a line the protocol cannot enforce after disclosure but can
 * enforce before it: changing the *data selection* is the owner's to do, while
 * changing the *terms of use* requires the recipient's authority. An owner can
 * narrow what they share freely; an owner asking the recipient to hold it for
 * a week instead of a month is proposing a different obligation, and PDPP must
 * not record that as agreed when nobody agreed to it.
 *
 * The accepted lists are enumerations, not capabilities. A recipient that
 * accepts a 7-day retention has accepted 7 days — not "whatever the owner
 * asks, up to 7 days", and not "the ability to accept retention terms". v0.2
 * is explicit that a capability advertisement alone is not acceptance.
 */
export interface RecipientTerms {
  /** Identifies the terms. Retained with the consent evidence. */
  id: string;
  /**
   * The version in force. Retained too: "the recipient agreed" is
   * unfalsifiable later if the document can change and nothing records which
   * text was in force at approval.
   */
  version: string;
  /** Retention terms the recipient has accepted, exactly. */
  accepted_retention?: Retention[];
  /** Purpose codes the recipient has accepted, exactly. */
  accepted_purpose_codes?: string[];
}

/**
 * Conditions the owner attached to their approval, beyond narrowing the data.
 *
 * These are *proposals*, not decisions: each must be covered by the request or
 * by recipient-authorized standing terms before it can become a commitment.
 */
export interface OwnerConditions {
  retention?: Retention;
  purpose_code?: string;
}

/** One RFC 9396 `authorization_details` entry of PDPP type. */
export interface SelectionRequest {
  type:
    | typeof PDPP_DATA_ACCESS_TYPE
    | typeof PDPP_DATA_ACCESS_TYPE_V02
    | typeof PDPP_DATA_ACCESS_TYPE_CANDIDATE;
  /** A request carries `id` alone; provenance is derived, never asserted. */
  source: { id: string };
  purpose_code: string;
  purpose_description?: string;
  access_mode: AccessMode;
  retention?: Retention;
  /** Required unless `selection_preset` is used. Exactly one of the two. */
  streams?: StreamRequest[];
  /** Alternative to explicit streams. Exactly one of the two. */
  selection_preset?: string;
  client_claims?: ClientClaims;
  /**
   * spec-core L1093 / AS item 14: unique absolute-URI processing-permission
   * identifiers. This build implements no processing permission, so any value
   * is rejected with `invalid_authorization_details` before consent
   * (`public-validation.ts`); the member exists here only so the request type
   * names what the AS refuses.
   */
  processing_permissions?: string[];
}

// ---------------------------------------------------------------------------
// Grant (§7)
// ---------------------------------------------------------------------------

export interface TimeConstraint {
  /** Frozen schema format; absent only for legacy grants. */
  type?: TimeType;
  /** Frozen `consent_time_field` from the retained declaration. */
  field: string;
  /** Inclusive (>=). */
  since?: string;
  /** Exclusive (<). A hard cap: applies to future records as well as past. */
  until?: string;
}

export interface StreamGrant {
  /** Always concrete. Issued grants never contain wildcards. */
  name: string;
  /** Unique, non-empty. Fan-in only when more than one handle is listed. */
  instance_ids: string[];
  /** Unique, non-empty, resolved. Authoritative for RS enforcement. */
  fields: string[];
  time_constraint?: TimeConstraint;
  /** Canonical key strings. Absent means all records in the stream. */
  resources?: string[];
  /**
   * Candidate grants only: the schema-required fields frozen from the
   * retained declaration at issuance, a subset of `fields`. The RS takes its
   * sparse-read floor from this set, never from a later declaration.
   */
  required_fields?: string[];
  /**
   * Locked v0.1.0 (AS item 13): the declared `cursor_field`, frozen at
   * issuance when its schema format is `date` or `date-time` and `fields`
   * includes it; otherwise absent. Client list reads sort by it.
   */
  sort_field?: string;
}

/**
 * What the client asked for on one stream, as the grant records it alongside
 * what was approved.
 *
 * v0.2 requires the grant to be the client's source of truth for the outcome,
 * including any narrowing the owner applied. Without this the client cannot
 * tell a narrowed grant from the request it sent — the approved `StreamGrant`
 * alone is indistinguishable from an unnarrowed one, so a client would have to
 * diff against its own memory of the request, which §7 forbids it from
 * treating as authority.
 */
export interface RequestedStream {
  name: string;
  necessity: "required" | "optional";
  /** The upper field limit as expanded from the request, before owner choices. */
  fields: string[];
  time_range?: TimeRange;
  minimum?: StreamMinimum;
}

/** The v0.2 requested-vs-approved record. Absent on v0.1 grants. */
export interface RequestedSelection {
  streams: RequestedStream[];
  /** Requested stream names the owner declined. Only optional streams can appear. */
  omitted_streams?: string[];
}

export interface Grant {
  /** `0.1.0` for v0.1 grants, `0.2.0` for v0.2. */
  version: string;
  grant_id: string;
  issued_at: string;
  subject: { id: string };
  client: { client_id: string; client_display?: ClientDisplay };
  /** Retained verbatim from the accepted declaration. */
  source: { kind: SourceKind; id: string };
  /** Opaque revision of the exact snapshot used, not a live lookup authority. */
  source_declaration: { version: string };
  purpose_code: string;
  purpose_description?: string;
  access_mode: AccessMode;
  streams: StreamGrant[];
  /** Informational; the resolved streams stay authoritative. */
  selection_preset?: string;
  retention?: Retention;
  /** Absent means no expiry. */
  expires_at?: string;
  /**
   * v0.2: what the client requested, beside the approved `streams` above.
   * Absent on v0.1 grants, whose contract has no such member.
   */
  requested?: RequestedSelection;
}

/** True for a grant issued under the v0.2 detail type. */
export function isV02Grant(grant: Grant): boolean {
  return grant.version === PDPP_GRANT_VERSION_V02;
}

// ---------------------------------------------------------------------------
// Source declaration snapshot (§5, only the parts §6/§7 resolution needs)
// ---------------------------------------------------------------------------

/**
 * §5 "Stream display metadata": human-readable copy for the consent UI.
 *
 * Authored by the connector maintainer, never by the requesting client. §5:
 * "The requesting client MUST NOT be able to override or supplement these
 * descriptions in the selection request. This separation ensures that the
 * consent UI's data descriptions are trustworthy regardless of the client's
 * intentions." That is what makes this the one data description on the consent
 * surface a hostile client cannot write.
 */
export interface DeclaredDisplay {
  /** Short consent-card name, e.g. "Who you follow". */
  label?: string;
  /**
   * What the data includes and, where relevant, what it EXCLUDES — e.g.
   * "…No DMs, profile details, or follower lists." The exclusion half is the
   * part an owner cannot reconstruct from a field list.
   */
  detail?: string;
  /**
   * spec-core L834 "Display text languages": the declaration authored
   * `label` / `detail` as a language map. The plain member above then holds
   * the `display.default_language` version, so a reader that predates
   * language maps keeps rendering a string; the AS chooses among the map's
   * versions per "Display language" (L1071) when it builds a review.
   */
  label_map?: LanguageMap;
  detail_map?: LanguageMap;
  /**
   * §5 `display.fields`: per-field consent text keyed by top-level field
   * name. Each key names a declared field (checked at acceptance). `label` /
   * `meaning` hold the plain or default-language version; the `_map` members
   * keep an authored language map so the AS can choose per AS item 34.
   */
  fields?: Record<string, DeclaredFieldDisplay>;
}

/** One §5 `streams[].display.fields` entry. */
export interface DeclaredFieldDisplay {
  label?: string;
  label_map?: LanguageMap;
  /** What the value records, e.g. "The day Oura assigns, in your local time". */
  meaning?: string;
  meaning_map?: LanguageMap;
}

export interface DeclaredStream {
  name: string;
  /**
   * §5 `streams[].description`: a short summary of the stream's contents.
   *
   * Explicitly NOT consent-surface metadata — §5 points at `display` for that.
   * Kept separate rather than coalesced so the AS can apply that precedence
   * (label → description → name) instead of guessing at render time.
   */
  description?: string;
  /** L834: `description` authored as a language map (see `DeclaredDisplay`). */
  description_map?: LanguageMap;
  /** §5 consent-surface metadata. Absent means the declaration authored none. */
  display?: DeclaredDisplay;
  /**
   * How records in this stream behave over time (§5).
   *
   * `mutable_state` records are upserted by key and carry version history;
   * `append_only` records are immutable, so a duplicate key is a no-op rather
   * than an update. Optional, defaulting to `mutable_state`, so declarations
   * written before this field existed keep their current meaning exactly.
   *
   * Before this existed the RS hardcoded `mutable_state` for every stream,
   * which made an `append_only` declaration silently coerced and the field
   * unfalsifiable for an ingesting producer.
   */
  semantics?: "mutable_state" | "append_only";
  /** Top-level field names the stream's schema defines. */
  fields: string[];
  /**
   * Fields a record of this stream cannot be valid without. Always included in
   * a resolved field set regardless of the requested allowlist — the per-stream
   * consent floor (§6 "Note on `fields`").
   */
  required_fields: string[];
  /**
   * Presence is the authoritative signal that the stream is time-range-capable
   * (§6 "Note on `time_range`").
   */
  consent_time_field?: string;
  /**
   * §5 `streams[].consent_time_content_may_exceed` (default false): a record
   * can contain data from outside its own `consent_time_field` value. Absent
   * means the declaration did not set it, which reads as false.
   */
  consent_time_content_may_exceed?: boolean;
  /** §5 `cursor_field`: the declared ordering field, when the stream has one. */
  cursor_field?: string;
  /** Arity of the primary key; `resources` entries are validated against it. */
  primary_key: string[];
  /** The stream's JSON Schema from a normative §5 declaration, when present. */
  schema?: Record<string, unknown>;
  /** Declared selection capabilities, e.g. `{ fields: true, resources: false }`. */
  selection?: Record<string, unknown>;
  /**
   * §5 `streams[].views`: named field subsets declared on this stream,
   * keyed by `id` in the declaration (kept as the view's `name` here).
   * A request naming one of these views resolves against this stream
   * first, before any top-level `views` entry of the same name.
   */
  views?: DeclaredView[];
  /** Declared query capabilities (§5), e.g. range filters per field. */
  query?: Record<string, unknown>;
  /** Declared relationships to other streams (§5), carried verbatim. */
  relationships?: unknown[];
}

export interface DeclaredView {
  name: string;
  /** Declaration-authored identifier (`streams[].views[].id`), when kept. */
  id?: string;
  /**
   * `streams[].views[].label` exactly as declared (a plain string or a
   * language map). Core §5: "Each view has `id`, a localizable `label`, and
   * `fields`".
   */
  label?: unknown;
  fields: string[];
}

export interface DeclaredPreset {
  /** Core L782: a preset is identified by `id`; requests name that id. */
  id?: string;
  /** Legacy identifier, matched only when no preset carries the id. */
  name?: string;
  streams: StreamRequest[];
}

/**
 * The exact declaration snapshot retained through validation, consent,
 * issuance, and consent evidence. A later current declaration never
 * substitutes for it (§9 AS item 16).
 */
export interface DeclarationSnapshot {
  source_id: string;
  source_kind: SourceKind;
  /**
   * §5 top-level `display`: the source's human-readable name for consent UIs.
   *
   * Without it the consent surface can only name a source by its registry URL.
   * Absent means the declaration authored none, and the surface falls back to
   * the id rather than rendering a blank.
   */
  display?: {
    name?: string;
    /** L834: `display.name` authored as a language map. */
    name_map?: LanguageMap;
    /**
     * L779 `display.default_language`: the language of every plain-string
     * display value. Absent means the declaration states none and the AS
     * must not assume one (L857).
     */
    default_language?: string;
  };
  /** Opaque revision identifier recorded into the grant. */
  version: string;
  /** Digest over the retrieved document, verified before the snapshot is trusted. */
  digest: string;
  streams: DeclaredStream[];
  views?: DeclaredView[];
  selection_presets?: DeclaredPreset[];
}

// ---------------------------------------------------------------------------
// Introspection (§8)
// ---------------------------------------------------------------------------

export type PdppTokenKind = "owner" | "client";

export interface PdppAuthorizationDetail {
  type: typeof PDPP_DATA_ACCESS_TYPE | typeof PDPP_DATA_ACCESS_TYPE_CANDIDATE;
  source: { kind: SourceKind; id: string };
  purpose_code: string;
  purpose_description?: string;
  access_mode: AccessMode;
  streams: StreamGrant[];
}

/**
 * The v0.2 client-visible authorization result: `{ type, grant }` carrying the
 * complete immutable grant.
 *
 * v0.2 forbids substituting the original selection request or a lossy summary.
 * The v0.1 detail above is exactly such a summary — it drops `retention`,
 * `expires_at`, the resolved client identity, and (under v0.2) the
 * requested-vs-approved record — so v0.2 carries the whole grant instead of a
 * projection of it. Both shapes coexist: a token covering a v0.1 grant still
 * returns the v0.1 detail, so an existing client sees no change.
 */
export interface PdppAuthorizationResultV02 {
  type: typeof PDPP_DATA_ACCESS_TYPE_V02;
  grant: Grant;
}

/**
 * The locked v0.1.0 client-visible authorization result (spec-core L1413, AS
 * item 32): `{ type, grant }` with the complete immutable grant, never the
 * lossy projection above. `type` is `https://pdpp.dev/data-access`; a grant
 * issued under the development alias carries the alias type.
 */
export interface PdppAuthorizationResult {
  type: typeof PDPP_DATA_ACCESS_TYPE | typeof PDPP_DATA_ACCESS_TYPE_CANDIDATE;
  grant: Grant;
}

/** Either revision's element, as it appears in `authorization_details`. */
export type PdppAuthorizationEntry =
  | PdppAuthorizationDetail
  | PdppAuthorizationResult
  | PdppAuthorizationResultV02;

/**
 * RFC 7662 introspection response with the PDPP extension members. An inactive
 * token returns exactly `{ active: false }` — RFC 7662 §2.2 forbids leaking
 * anything else about a token that is revoked, expired, or simply unknown.
 */
export interface PdppIntrospectionResponse {
  active: boolean;
  pdpp_token_kind?: PdppTokenKind;
  subject_id?: string;
  /** Owner tokens only. Source-wide tokens may omit an instance list. */
  instance_ids?: string[];
  /** Owner tokens only. Limits the token to one source's connections. */
  source_id?: string;
  grant_id?: string;
  client_id?: string;
  /** Unix epoch seconds. Omitted when the token never expires. */
  exp?: number;
  /**
   * One element per covered grant, in that grant's own revision shape. v0.2
   * requires the AS to return the same resolved grant facts to the client and
   * to an authenticated RS apart from token-specific active-state and expiry,
   * which is why this is the same projection the token response uses.
   */
  authorization_details?: PdppAuthorizationEntry[];
  /**
   * RS-only (spec-core §8, L2002): each handle the token can use → the
   * instance the RS stores. Never returned to a client.
   */
  pdpp_instance_bindings?: PdppInstanceBinding[];
}

/** Why a token did not resolve. Drives the RS error; never echoed to the client. */
export type InactiveReason =
  | "unknown"
  | "expired"
  | "revoked"
  | "grant_revoked"
  | "grant_expired"
  | "unsupported_legacy_shape"
  /** Core 2010: the grant's `required_fields` floor fails the RS's checks. */
  | "grant_invalid"
  | "unsupported_version";

/**
 * The co-located equivalent of an introspection call. The RS resolves a token
 * through this one path and enforces only from the result (§8 "Grant
 * enforcement"): no second authority, no live declaration lookup.
 */
export interface PdppTokenContext {
  active: boolean;
  tokenKind?: PdppTokenKind;
  subjectId?: string;
  /** Owner tokens only. The RS enforces this persisted scope directly. */
  instanceIds?: string[];
  /** Owner tokens only. The AS and RS enforce this source scope directly. */
  sourceId?: string;
  /**
   * Client tokens only. An owner token carries no grant. This is the RS
   * enforcement view: its `instance_ids` are the instances the RS stores.
   */
  grant?: Grant;
  clientId?: string;
  expiresAt?: string;
  inactiveReason?: InactiveReason;
  /**
   * AS item 29: stored instance → this client's pairwise handle, for a grant
   * issued with pairwise handles. The RS shows a client only these handles
   * (record and tombstone `instance_id`, blob `fetch_url`) and resolves the
   * client's `instance_id` parameter through them. Absent: the client's
   * handles are the stored instance ids (owner tokens, older grants).
   */
  clientInstanceHandles?: Record<string, string>;
}

/** spec-core §8 `pdpp_instance_bindings` entry (RS-only). */
export interface PdppInstanceBinding {
  source_id: string;
  /** Client tokens: the stream the handle authorizes. */
  stream?: string;
  /** The handle the token's holder uses. */
  instance_id: string;
  /** Opaque: the instance the RS stores. */
  rs_instance: string;
}

export type GrantStatus = "active" | "expired" | "revoked";

/**
 * Whether a request type resolves under the locked PDPP Core v0.1.0 rules.
 *
 * The locked type `https://pdpp.dev/data-access` uses them by default. The
 * development alias `…/candidate-0.1.0` (behind `protocolProfile:
 * "candidate-0.1.0"`) uses the same rules. The pre-lock rule set that the
 * plain type used to select is no longer reachable for new requests.
 */
export function usesLockedRules(type: string | undefined): boolean {
  return (
    type === PDPP_DATA_ACCESS_TYPE || type === PDPP_DATA_ACCESS_TYPE_CANDIDATE
  );
}

/**
 * Whether an issued grant carries the locked v0.1.0 shape.
 *
 * Locked grants use `version: "0.1.0"` (spec-core §7: "This contract requires
 * exactly `0.1.0`"), the same value pre-lock grants carried, so they are told
 * apart by shape: every StreamGrant of a locked grant carries a
 * `required_fields` array (AS item 51: "Includes an empty array for an empty
 * floor"). Candidate-alias grants carry their own version string.
 */
export function grantUsesLockedRules(
  grant:
    | {
        version: string;
        streams?: ReadonlyArray<{ required_fields?: unknown }>;
      }
    | undefined,
): boolean {
  if (!grant) return false;
  if (grant.version === PDPP_GRANT_VERSION_CANDIDATE) return true;
  return (
    grant.version === PDPP_GRANT_VERSION &&
    Array.isArray(grant.streams) &&
    grant.streams.length > 0 &&
    grant.streams.every((s) => Array.isArray(s.required_fields))
  );
}

/**
 * A persisted grant issued under the pre-lock rules: `0.1.0` without the
 * locked shape. AS item 21 / §7 "Version layering": such state is rejected
 * before use, missing facts are not reconstructed from current configuration,
 * and fresh consent is required.
 */
/**
 * Whether persisted grant state is a contract this build supports (§7
 * "Version layering": "MUST reject any persisted authorization state whose
 * version or shape it cannot validate against a supported contract").
 * An allowlist: locked v0.1.0 shape, the candidate alias, or v0.2.
 */
/**
 * Whether a grant version carries a major this build does not support.
 * Supported grants are 0.x; a 1.x-or-later grant is answered
 * 400 unsupported_version rather than as an inactive/legacy grant.
 */
export function hasUnsupportedGrantMajor(version: unknown): boolean {
  if (typeof version !== "string") return false;
  const match = /^(\d+)\./.exec(version);
  return match !== null && Number(match[1]) >= 1;
}

export function isSupportedPersistedGrant(
  grant:
    | {
        version: string;
        streams?: ReadonlyArray<{ required_fields?: unknown }>;
      }
    | undefined,
): boolean {
  if (!grant) return false;
  const supportedVersion =
    grantUsesLockedRules(grant) || grant.version === PDPP_GRANT_VERSION_V02;
  return supportedVersion && persistedGrantShapeProblem(grant) === null;
}

const isStr = (v: unknown): v is string => typeof v === "string" && v !== "";
const isStrArray = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every((x) => typeof x === "string");
const isObj = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/**
 * The first reason a persisted grant document cannot be interpreted as a
 * grant of its declared version, or null. Core §7 "Version layering": a
 * reader MUST reject persisted state whose shape it cannot validate, so a
 * document that parses as JSON but lacks a member the enforcement path reads
 * is refused here, not later at the point of use.
 */
export function persistedGrantShapeProblem(grant: unknown): string | null {
  if (!isObj(grant)) return "grant is not an object";
  for (const key of ["grant_id", "issued_at", "purpose_code"])
    if (!isStr(grant[key])) return `${key} is missing`;
  if (!isObj(grant.subject) || !isStr(grant.subject.id))
    return "subject.id is missing";
  if (!isObj(grant.client) || !isStr(grant.client.client_id))
    return "client.client_id is missing";
  if (
    !isObj(grant.source) ||
    !isStr(grant.source.kind) ||
    !isStr(grant.source.id)
  )
    return "source is malformed";
  if (
    !isObj(grant.source_declaration) ||
    !isStr(grant.source_declaration.version)
  )
    return "source_declaration.version is missing";
  if (grant.access_mode !== "single_use" && grant.access_mode !== "continuous")
    return "access_mode is not recognised";
  if (grant.expires_at !== undefined && !isStr(grant.expires_at))
    return "expires_at is malformed";
  if (!Array.isArray(grant.streams)) return "streams is missing";
  for (const stream of grant.streams) {
    if (
      !isObj(stream) ||
      !isStr(stream.name) ||
      !isStrArray(stream.instance_ids) ||
      !isStrArray(stream.fields)
    )
      return "a stream grant is malformed";
  }
  if (grant.version === PDPP_GRANT_VERSION_V02) {
    const requested = grant.requested;
    if (!isObj(requested) || !Array.isArray(requested.streams))
      return "requested selection is missing";
    for (const r of requested.streams) {
      if (
        !isObj(r) ||
        !isStr(r.name) ||
        (r.necessity !== "required" && r.necessity !== "optional") ||
        !isStrArray(r.fields)
      )
        return "a requested stream is malformed";
    }
    if (
      requested.omitted_streams !== undefined &&
      !isStrArray(requested.omitted_streams)
    )
      return "omitted_streams is malformed";
  }
  // Last, so a grant that is also malformed elsewhere keeps its legacy-shape
  // answer: only a grant whose sole fault is the required-fields floor is
  // answered with `grant_invalid` (see `isRequiredFieldsFault`).
  if (!requiredFieldsAreValid(grant)) return REQUIRED_FIELDS_FAULT;
  return null;
}

/** The `persistedGrantShapeProblem` result for a grant whose only fault is Core 2010's floor. */
const REQUIRED_FIELDS_FAULT =
  "a stream grant's required_fields are not a unique list within its fields";

/**
 * Core 2010-2012: every StreamGrant of a locked grant carries a
 * `required_fields` array of unique strings, each also in that StreamGrant's
 * `fields`; an absent member is not an empty set. Two shapes are exempt from the
 * "carries" half. A 0.1.0 grant where no stream has the member at all is the
 * pre-lock shape, a legacy grant (AS item 21) that fails as legacy. A 0.2.0
 * grant is the private v0.2 contract, whose streams carry the member only when
 * the request had a floor. A member that is present is always checked.
 */
function requiredFieldsAreValid(grant: Record<string, unknown>): boolean {
  const streams = grant.streams as Array<Record<string, unknown>>;
  const mustCarry =
    grant.version === PDPP_GRANT_VERSION_CANDIDATE ||
    (grant.version === PDPP_GRANT_VERSION &&
      streams.some((s) => s.required_fields !== undefined));
  return streams.every((s) => {
    const floor = s.required_fields;
    if (floor === undefined) return !mustCarry;
    return (
      isStrArray(floor) &&
      new Set(floor).size === floor.length &&
      floor.every((f) => (s.fields as string[]).includes(f))
    );
  });
}

/**
 * Whether a persisted grant of a supported version fails only Core 2010's
 * required-fields checks. The RS answers it 403 `grant_invalid`; every other
 * unreadable grant stays `unsupported_legacy_shape`.
 */
export function isRequiredFieldsFault(grant: unknown): boolean {
  if (!isObj(grant)) return false;
  const version = grant.version;
  const supported =
    version === PDPP_GRANT_VERSION ||
    version === PDPP_GRANT_VERSION_CANDIDATE ||
    version === PDPP_GRANT_VERSION_V02;
  return (
    supported && persistedGrantShapeProblem(grant) === REQUIRED_FIELDS_FAULT
  );
}

export function isPreLockGrant(
  grant:
    | {
        version: string;
        streams?: ReadonlyArray<{ required_fields?: unknown }>;
      }
    | undefined,
): boolean {
  return grant?.version === PDPP_GRANT_VERSION && !grantUsesLockedRules(grant);
}
