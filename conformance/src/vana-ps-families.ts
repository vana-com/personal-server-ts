// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The case families, supplied by the Vana Personal Server's own HTTP surface.
//
// A family control is supplied only when the server has a real route that does
// the thing. A control the server lacks is left off, and the case that needs
// it reads Not run naming it; nothing here invents a stand-in behaviour. A call the server refuses is passed to the
// suite as a product answer (adapterStep or ProductAnswer), never read as a missing input here.
// docs/vana-personal-server.md lists, per family, what is and is not
// supplied and why.

import { submitDeclarationDocumentTo } from "./vana-s-held6.ts";
import { vanaW4Deployment } from "./vana-w4-build-a.ts";
import { createHash, randomBytes } from "node:crypto";
import type {
  AuthorizationControls,
  AuthorizationFamily,
  AuthorizationOwnerChoice,
  AuthorizationReview,
  AuthorizationReviewTerms,
  FamilyAdapters,
  LockedOwnerChoice,
  OwnerSelection,
  OwnerSelectionResult,
  SelectionDecision,
  SelectionFixture,
  SelectionOutcome,
  SelectionSubmission,
  SourceArtifactsFamily,
  TokenLifecycleFamily,
  TokenOwnerChoice,
} from "@pdpp/conformance-suite";
import {
  adapterStep,
  CORE_HTTP_VERSION,
  CaseStop,
  PDPP_VERSION_HEADER,
  ProductAnswer,
  decidingRun,
  recordProductExchange,
  SELECTION_FIXTURE as FIXTURE,
  type SentParameters,
  stop,
} from "@pdpp/conformance-suite";
import { mintOwnerToken, requireOwnerToken } from "./vana-ps-owner.ts";
import { finalApprovalReview, type LockedField, type OwnerPage } from "./vana-ps-page.ts";
import { accessModeOf, otherDisclosureWording, presentationFromPage, termsFromPage, VANA_DISCLOSURE_TEMPLATE } from "./vana-ps-page-read.ts";
import { type OwnerChoices, onVanaTeardown, ownerChoiceBody, ownerChoiceQuery, ownerConditionBody } from "./vana-ps-adapter.ts";
import { entryMode } from "./vana-ltrp1.ts";
import { vanaHostedClientIdentity } from "./vana-ps-hosted-identity.ts";
import { readFileSync } from "node:fs";
import { type VanaIdentityClients, vanaIdentityClientFor } from "./vana-registry-identity.ts";
import { openVanaOwnerLifecycle } from "./vana-ps-lifecycle.ts";
import { LIFECYCLE_EXPIRY_CLIENT_ID } from "./vana-ps-lifecycle-reads.ts";
import { vanaErasureConfirmation, vanaNarrowing, vanaOwnerReceiptView, type OwnerEndingRoutes } from "./vana-ps-owner-ending.ts";
import type { DisposableResources } from "./vana-wrva.ts";
import { vanaResources } from "./vana-ps-resources.ts";
import { vanaOtherSourceInstance } from "./vana-elig3.ts";
import { vanaCountRecords } from "./vana-s-disp.ts";
import { seedVanaSelectionFixture, vanaSelectionDeclaration, vanaSelectionTimeType } from "./vana-ps-selection.ts";
import { vanaDeclarationBindings } from "./vana-ps-declare.ts";
import { vanaEligibility } from "./vana-ps-eligibility.ts";
import { vanaPublicEntry } from "./vana-ps-public-entry.ts";
import { ownerSourceServing } from "./vana-fan-f34.ts";
import { ownerHeadersFor, serverReviewLocation } from "./vana-w4-acc-b.ts";
import { vanaDeclarationReader, vanaTwoStreamFloorReader } from "./vana-s-decl.ts";
import { vanaSelectionDeclarationHooks } from "./vana-ps-selection-declarations.ts";
import type { LogoHostRecorder } from "./vana-creg3-logo.ts";
import { vanaRenderHooks } from "./vana-ps-render.ts";

export interface VanaFamilyConfig {
  /**
   * The owner consent surface in front of this server: Vana Account's PDPP consent routes. When set,
   * the owner's review, approval and denial go through Account exactly as its consent page sends them
   * (an Account session cookie plus the owner's PS token in `x-pdpp-owner-token`). When absent, the
   * owner steps go to the server's own owner routes.
   */
  readonly account?: { readonly origin: string; readonly sessionCookie: string };
  /** True for a disposable server Account fronts: private selection variants are arranged by declaring on it. */
  readonly disposableOwnerPage?: boolean;
  readonly baseUrl: string;
  /** Pre-registered client and its exactly matching redirect URI. */
  readonly clientId: string;
  /** Read the synthetic declaration file this launcher provisioned, never an arbitrary product declaration. */
  readonly readSelectionDeclaration?: () => unknown;
  /** Operator credential for POST /pdpp/declarations. */
  readonly operatorToken?: string;
  /** Set only on the disposable server (src/vana-wrva.ts). */
  readonly disposable?: DisposableResources;
  /** A second pre-registered client for the same owner and instance, with the same redirect URI. */
  readonly otherClientId?: string;
  /** Clients the server was booted with in each requester identity state (see vana-registry-identity.ts). */
  readonly identityClients?: VanaIdentityClients;
  readonly ownerBootstrapToken: string;
  /**
   * The owner's page, driven in a headless browser. When set, an owner review of a request the page can show is read
   * from and decided on Account's /pdpp/authorize page; any other review takes the JSON route below.
   */
  readonly page?: OwnerPage;
  /** The run's listener on the logo host a client's logo_uri names (src/vana-creg3-logo.ts). */
  readonly logoHost?: LogoHostRecorder;
  /** The run's artifact directory (the page directory); the logo host listener's log is written there. */
  readonly artifactDir?: string;
  readonly purposeCode: string;
  readonly redirectUri: string;
  readonly sourceId: string;
  /** A stream a client grant can read, with fields that stream declares. */
  readonly stream: { readonly name: string; readonly fields: readonly string[] };
}

export const VANA_SERVER_LIMITS: readonly string[] = [
  "One owner, one instance per source, single process. Introspection is the owner-authenticated co-located route.",
  "The authorization journey is a session (authorize, review, approve, PKCE exchange); the server publishes no RFC 9126 pushed-authorization endpoint.",
  "The main server has no clock control. The launcher can provide a separate clocked lifecycle process; no crash or restart control is supplied.",
];

/**
 * Whose state the acceptance of a source's declaration is on this server: the owner's. The authorization endpoint
 * checks only owner-independent facts in public (the declaration registry is per-owner state, so every check that
 * needs the declaration runs later), and defers the declaration-dependent checks to authenticated review, where a
 * failure ends for the client in the same `access_denied` as an owner decline. The source is worded without a path or
 * line of the Personal Server's code: a published report names no private source file.
 */
export const VANA_DECLARATION_ACCEPTANCE: NonNullable<AuthorizationFamily["declarationAcceptance"]> = {
  scope: "owner",
  source:
    "The Personal Server's declaration registry is per-owner state, and the server checks declaration acceptance in authenticated review, not on the authorization endpoint",
};

/** The client entry the family plays, because the deployment's client-facing step is outside it. */
export const VANA_ENTRY_LIMIT =
  "The advertised authorization_endpoint serves no client GET: in production Context Gateway takes the client's request and the owner's consent surface opens the server session. The run sends each client authorization request to the advertised endpoint first, and when it answers 404 or 405 plays that step: the request goes to the server as POST /pdpp/v1/authorize with the owner's token and the client's own parameters, and an accepted session answers 302 to the owner review. Evidence from that step is labelled 'Owner-session authorize route', and AS-1 reads Not verified, because no client request reached an entry of the assessed deployment.";

/** What the composed deployment adds when Account supplies the owner steps. */
/** Grant records the run's own input decides on this deployment, disclosed rather than read as earned. */
export const VANA_GRANT_SAMPLE_LIMIT =
  "Sampled: the run requests only canonical record keys and this server keeps one instance per source, so 7-1403-4 (resources issued in canonical form) and 7-1403-5 (the single-handle condition) cannot fail here.";

export const VANA_ACCOUNT_LIMITS: readonly string[] = [
  "The owner's review, approval and denial go through Vana Account's consent routes (/api/pdpp-consent/:session/review|approve|deny), which authenticate the Account owner and forward to the server.",
  "Account's owner sign-in (Privy) is not exercised: the run opens one Account session row in a disposable Account database, the row Account's own session store writes after sign-in.",
  "The owner's PS token reaches Account in x-pdpp-owner-token, as the owner's browser sends it; the run mints it from the server's boot credential instead of a wallet signature.",
  "Account's consent page is not rendered: in production it opens only from a Context Gateway flow, which is outside this deployment. The review is read from the route the page calls.",
];

/**
 * What the owner step reads and does when the page is driven. Which path each review used is in the run's pages/index.json;
 * the counts are appended where the report is written.
 */
export const VANA_PAGE_LIMITS: readonly string[] = [
  "The owner's review, approval and denial run in Account's /pdpp/authorize page, in headless Chromium: the client's request is pushed to Account (POST /api/pdpp/par), the page opens its own Personal Server session for it and the run reads what the page renders and clicks its approve and deny controls. The Personal Server verifies a real wallet signature for the owner, made by the run's own owner wallet through Account's test signer; Account's sign-in (Privy) is not exercised.",
  "The client's request first opens a server session on the JSON route (POST /pdpp/v1/authorize with the owner's token), so the server's own answer to the client's request is what the entry records read. The page then opens a second session for the same parameters; the first is left undecided. A review the page cannot show (a request Account's pushed-request route does not take, or a page that does not render a review) takes the JSON route and is marked 'json-fallback' in pages/index.json.",
  "A disclosure statement is read from the page's rendered text after the 'Customize fields & details' section is open: the page shows one line about copies after access ends before that, and the statements are inside the section. The facet of each statement is the run's reading of what the sentence says.",
  "The page has no control for the grant's expiry or the owner's language, and none that picks among instances; a record that needs one reads Not verified naming it. Core 1250 makes narrowing and Core 1280 expiry choice a MAY.",
];

/** The owner-step limits when the page is driven, with how many reviews each path served. */
function pageLimits(page: OwnerPage): readonly string[] {
  const { page: onPage, fallback } = page.counts();
  return [
    ...VANA_PAGE_LIMITS,
    "The server's own review of the entry session, the comparison with the page, and any review the page could not show use the owner's token minted from the server's boot credential and Account's JSON consent routes.",
    `Owner reviews so far: ${onPage} on the page, ${fallback} on the JSON route because the page could not be used (reasons per review: pages/index.json in the run's output).`,
  ];
}

/** The parameters the adapter sent for each response of the played step, decoded: what the suite compares with its own. */
const sentFor = new WeakMap<Response, SentParameters>();

const sentDetail = (response: Response): { readonly sent?: SentParameters } => {
  const sent = sentFor.get(response);
  return sent === undefined ? {} : { sent };
};

/** The authorization parameters a client puts in the query as JSON text. */
const JSON_QUERY_PARAMETERS = ["authorization_details", "client_display"] as const;

/**
 * The client-facing authorization entry. In Vana's deployment a client never reaches the server's
 * authorization endpoint itself: Context Gateway takes the client's request and the owner's own consent
 * surface opens the server session with the owner's token (Account's openPersonalServerSession,
 * POST /pdpp/v1/authorize). This plays that step for a client's authorization request, so the server
 * decides on exactly the parameters the client sent. An accepted request answers 302 to the owner
 * interaction; a refusal is the server's own reply, unchanged.
 */
async function openOwnerSession(
  config: VanaFamilyConfig,
  http: Fetch,
  sessions: SessionSources,
  request: Request
): Promise<Response> {
  const url = new URL(request.url);
  const parameters: Record<string, unknown> = Object.fromEntries(url.searchParams);
  // A client sends these two as JSON text in the query; the server's session route takes them as JSON members of its
  // request body. Left as text, the server refuses `client_display` ("client_display must be an object") before any
  // owner review exists.
  for (const name of JSON_QUERY_PARAMETERS) {
    const value = url.searchParams.get(name);
    if (value === null) {
      continue;
    }
    try {
      parameters[name] = JSON.parse(value) as unknown;
    } catch {
      // Unparseable JSON is still the client's request; the server judges it as sent.
    }
  }
  const opened = await openSession(config, http, sessions, parameters);
  const session = (await opened
    .clone()
    .json()
    .catch(() => undefined)) as { session_id?: unknown } | undefined;
  // What was sent is the decoded form of the client's query, member for member (`authorization_details` and
  // `client_display` as objects): the suite compares it with the request it built.
  if (opened.status !== 201 || typeof session?.session_id !== "string" || !session.session_id) {
    sentFor.set(opened, parameters);
    return opened;
  }
  const location = isRecoveryRequest(parameters)
    ? serverReviewLocation(config.baseUrl, session.session_id)
    : reviewLocation(config, session.session_id);
  const entered = new Response(null, { status: 302, headers: { location } });
  sentFor.set(entered, parameters);
  return entered;
}

/** The owner's surface opens the server session for a client's parameters, with the owner's token. */
async function openSession(
  config: VanaFamilyConfig,
  http: Fetch,
  sessions: SessionSources,
  parameters: Readonly<Record<string, unknown>>
) {
  // The owner's token is scoped to the source the request names; a request that names none the server
  // serves goes with the deployment's own, and the server decides it.
  const requested = requestedSource(parameters);
  const named =
    requested === undefined ? null : await mintOwnerToken(config.baseUrl, config.ownerBootstrapToken, requested, http);
  const send = async (owner: string) =>
    await http(`${config.baseUrl}/pdpp/v1/authorize`, {
      method: "POST",
      headers: { authorization: `Bearer ${owner}`, "content-type": "application/json" },
      redirect: "manual",
      body: JSON.stringify(parameters),
    });
  let opened = await send(named ?? (await ownerBearer(config, http)));
  let recoverySource: string | undefined;
  if (requested === undefined && isRecoveryRequest(parameters) && opened.status === 400) {
    // A lifecycle recovery request names grants, not a source. The server verifies each grant against the owner's
    // token, which is scoped to one source, so the owner's surface tries the source of each grant this run opened a
    // session for, as the owner's own ending does (endGrant). The first source whose token the server accepts decides.
    for (const sourceId of new Set([...[...sessions.values()].map(({ source }) => source)])) {
      // biome-ignore lint/performance/noAwaitInLoops: the next source is tried only when this one's token is refused
      const token = await mintOwnerToken(config.baseUrl, config.ownerBootstrapToken, sourceId, http);
      if (token === null) {
        continue;
      }
      // biome-ignore lint/performance/noAwaitInLoops: the next source is tried only when this one's token is refused
      const retried = await send(token);
      opened = retried;
      if (retried.status === 201) {
        recoverySource = sourceId;
        break;
      }
    }
  }
  if (opened.status !== 201) {
    // The server's refusal of the client's request is the exchange the verdict rests on: keep it on the running case.
    recordProductExchange({
      method: "POST",
      url: `${config.baseUrl}/pdpp/v1/authorize`,
      requestHeaderNames: ["authorization", "content-type"],
      status: opened.status,
      headers: opened.headers,
      body: await opened.clone().text(),
    });
  }
  if (opened.status !== 201 && process.env.VANA_TRACE) {
    // VANA_TRACE=1: show the server's refusal, to tell it from an arrangement fault.
    process.stderr.write(
      `  POST /pdpp/v1/authorize ${JSON.stringify(parameters)} -> ${opened.status} ${(await opened.clone().text()).slice(0, 400)}\n`
    );
  }
  const session = (await opened
    .clone()
    .json()
    .catch(() => undefined)) as { session_id?: unknown } | undefined;
  if (opened.status === 201 && typeof session?.session_id === "string") {
    sessions.set(session.session_id, {
      parameters,
      // The review mints its owner token again for the source the request names, even when no token could be minted when the
      // session opened (after the owner's eligibility changed): a token for the deployment's source is refused for it.
      source: recoverySource ?? requested ?? config.sourceId,
    });
  }
  return opened;
}

const GRANT_LIFECYCLE_TYPE = "https://pdpp.dev/grant-lifecycle";

/** A lifecycle recovery request: its one authorization detail is of the grant-lifecycle type (Core 1802). */
function isRecoveryRequest(parameters: Readonly<Record<string, unknown>>): boolean {
  return rows(parameters.authorization_details).some((detail) => object(detail).type === GRANT_LIFECYCLE_TYPE);
}

/** The source a client's authorization request names in its first authorization detail, if it names one. */
function requestedSource(parameters: Readonly<Record<string, unknown>>): string | undefined {
  const [first] = rows(parameters.authorization_details);
  const { id } = object(object(first).source);
  return typeof id === "string" && id.length > 0 ? id : undefined;
}

/** The session id in an owner review location (Account's consent route or the server's own). */
function sessionOf(reviewUrl: URL): string {
  const segments = reviewUrl.pathname.split("/").filter(Boolean);
  return decodeURIComponent(segments.at(-2) ?? "");
}

/** Where the owner reviews a pending session: Account's consent route when Account fronts the server. */
function reviewLocation(config: VanaFamilyConfig, sessionId: string): string {
  const id = encodeURIComponent(sessionId);
  return config.account
    ? `${config.account.origin}/api/pdpp-consent/${id}/review`
    : `${config.baseUrl}/pdpp/v1/authorize/${id}/review`;
}

type Json = Record<string, unknown>;
const object = (value: unknown): Json =>
  typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : {};
const rows = (value: unknown): readonly unknown[] => (Array.isArray(value) ? value : []);
const text = (value: unknown): string | undefined =>
  typeof value === "string" && value.length > 0 ? value : undefined;

/**
 * The declaration name the server chose from a language map, with the language tag it chose: the review's own list of
 * chosen display values (`display_values`), which its digest covers. A flat name carries no tag and is left to the page.
 */
function chosenDeclarationLabel(review: Json): Pick<AuthorizationReviewTerms, "declarationLabel"> {
  const row = rows(review.display_values)
    .map(object)
    .find((entry) => entry.id === "display.name");
  return row && text(row.language) && text(row.value)
    ? { declarationLabel: { member: "display.name", language: String(row.language), text: String(row.value) } }
    : {};
}

/** Map the server's review model (`review` in GET .../review) onto the suite's review terms. Unshown terms stay absent. */
export function vanaReviewTerms(review: Json): AuthorizationReviewTerms {
  const data = object(review.data);
  const policy = object(review.policy);
  const requester = object(review.requester);
  const expiresAt = data.expires_at;
  return {
    accessMode: data.access_mode === "single_use" ? "single_use" : "continuous",
    earlierDeclarationLabels: [],
    streams: rows(data.streams).map((entry) => {
      const stream = object(entry);
      const window = object(stream.time_constraint);
      const name = String(stream.name);
      const field = text(window.field);
      const type = field === undefined ? undefined : vanaSelectionTimeType(name, field);
      return {
        name,
        fields: rows(stream.fields).map(String),
        instance_ids: rows(stream.instance_ids).map(String),
        required_fields: rows(stream.required_fields).map(String),
        ...(Array.isArray(stream.resources) ? { resources: stream.resources.map(String) } : {}),
        ...(text(stream.sort_field) ? { sort_field: String(stream.sort_field) } : {}),
        ...(field && type
          ? {
              time_constraint: {
                field,
                type,
                ...(text(window.since) ? { since: String(window.since) } : {}),
                ...(text(window.until) ? { until: String(window.until) } : {}),
              },
            }
          : {}),
      };
    }),
    ...chosenDeclarationLabel(review),
    ...(text(requester.client_id) ? { clientId: String(requester.client_id) } : {}),
    // The requester metadata the AS resolved and the claims it bound, as the review model carries them.
    ...(Object.keys(object(requester.display)).length > 0 ? { clientDisplay: object(requester.display) } : {}),
    ...(Array.isArray(object(review.client_claims).commitments)
      ? { clientClaims: rows(object(review.client_claims).commitments).map(String) }
      : {}),
    ...(text(requester.display_name) ? { requesterLabel: String(requester.display_name) } : {}),
    ...(text(policy.purpose_code) ? { purposeCode: String(policy.purpose_code) } : {}),
    ...(text(policy.purpose_description) ? { purposeDescription: String(policy.purpose_description) } : {}),
    ...(policy.retention === undefined ? {} : { retention: policy.retention }),
    ...(typeof expiresAt === "string" ? { expiresAt } : {}),
  };
}

/** The server answers an owner decision with `{ redirect_uri }`; a browser follows it. Express that as the redirect. */
async function asRedirect(response: Response): Promise<Response> {
  if (!response.ok) {
    return response;
  }
  const body = (await response
    .clone()
    .json()
    .catch(() => undefined)) as { redirect_uri?: unknown } | undefined;
  return typeof body?.redirect_uri === "string"
    ? new Response(null, { status: 302, headers: { location: body.redirect_uri } })
    : response;
}

/**
 * The owner's streams, fields and time bounds as the server's review and approve routes carry them (and Account's, which
 * forward them): `decline[s]`, `field[s]` and `since[s]`/`until[s]` on the review, `owner_choices` on the approval. An
 * instance or resource pick has no such member: it is not offered.
 */
function ownerChoicesOf(streams: NonNullable<AuthorizationOwnerChoice["streams"]>): OwnerChoices {
  const declineStreams: string[] = [];
  const fields: Record<string, readonly string[]> = {};
  const timeRange: Record<string, { since?: string; until?: string }> = {};
  for (const [name, wanted] of Object.entries(streams)) {
    if (wanted === null) {
      declineStreams.push(name);
      continue;
    }
    if (wanted.instanceIds !== undefined || wanted.resources !== undefined) {
      throw stop.control(
        "owner-review.instance-pick",
        `An owner choice of instances or resources for ${name}, which the review and approval routes do not carry`
      );
    }
    if (wanted.fields !== undefined) {
      fields[name] = wanted.fields;
    }
    if (wanted.timeRange !== undefined) {
      const { since, until } = wanted.timeRange;
      timeRange[name] = { ...(since === undefined ? {} : { since }), ...(until === undefined ? {} : { until }) };
    }
  }
  return { declineStreams, fields, timeRange };
}

/**
 * An owner choice that also proposes retention terms. The owner's page has no control for them; the owner routes
 * (`/review` query `retention_*`, `/approve` body `owner_conditions`) do, so a proposal goes through those routes.
 */
type ProposedChoice = AuthorizationOwnerChoice & { readonly retention?: NonNullable<OwnerChoices["retention"]> };

/** True when the owner's choice names streams and declines every one of them. */
function declinesEveryStream(choice: AuthorizationOwnerChoice): boolean {
  const named = Object.values(choice.streams ?? {});
  return named.length > 0 && named.every((wanted) => wanted === null);
}

/**
 * The owner's review and decision on the JSON route: Account's consent routes when Account fronts the server, else the
 * server's own owner routes. This is the path where the page cannot be reached, and the one the page's review is
 * compared with. It carries the owner's streams, fields and time bounds, not an expiry, a language or a representative.
 */
function jsonOwnerReview(config: VanaFamilyConfig, http: Fetch, sessions: SessionSources) {
  return async (location: string, choice?: AuthorizationOwnerChoice): Promise<AuthorizationReview | null> => {
    const retention = (choice as ProposedChoice | undefined)?.retention;
    const narrowing =
      choice?.streams === undefined && retention === undefined
        ? undefined
        : { ...ownerChoicesOf(choice?.streams ?? {}), ...(retention === undefined ? {} : { retention }) };
    if (choice?.expiresAt !== undefined) {
      throw stop.control("owner-review.expiry", "An owner review control that sets the grant expiry");
    }
    if (choice?.language !== undefined) {
      throw stop.control("owner-review.language", "An owner language choice on the consent surface");
    }
    if (choice?.representativeSessions !== undefined) {
      throw stop.control("owner-review.representatives", "Authorized and unauthorized representative sessions");
    }
    const reviewUrl = new URL(location);
    const reviewedSource = sessions.get(sessionOf(reviewUrl))?.source ?? config.sourceId;
    const owner = await ownerBearer(config, http, reviewedSource);
    const sessionUrl = reviewUrl.href.replace(REVIEW_SUFFIX, "");
    const headers = ownerHeadersFor(reviewUrl, config.account, owner);
    // The review is a product call: a refusal goes to the suite as the answer of `authorization.review`, which
    // attributes it by the duty Core places on the product at that step.
    const reviewed = await adapterStep(
      "authorization.review",
      async () => {
        const choiceUrl = new URL(reviewUrl);
        for (const [key, value] of new URLSearchParams(ownerChoiceQuery(narrowing).slice(1))) {
          choiceUrl.searchParams.append(key, value);
        }
        const answered = await http(choiceUrl, { headers, redirect: "manual" });
        if (!answered.ok && process.env.VANA_TRACE) {
          // VANA_TRACE=1: show the server's refusal, to tell a product answer from an arrangement fault.
          process.stderr.write(
            `  GET ${reviewUrl.pathname} -> ${answered.status} ${(await answered.clone().text()).slice(0, 400)}\n`
          );
        }
        return answered;
      },
      { request: { method: "GET", url: `${reviewUrl.origin}${reviewUrl.pathname}` } }
    );
    const envelope = object(await reviewed.json().catch(() => undefined));
    const review = object(envelope.review ?? envelope.recovery);
    const digest = text(review.review_digest);
    if (!digest) {
      // The server asks the owner to choose an instance before it shows a review.
      return null;
    }
    const shown = vanaReviewTerms(review);
    const choicesBody = ownerChoiceBody(narrowing);
    const conditionsBody = ownerConditionBody(narrowing);
    // The decision carries an owner token minted for the reviewed source when the owner decides: a token minted at
    // review time stops being scoped to the source once the owner removes the reviewed connection, and the server
    // then refuses the approval for the token, not for the change the owner made.
    const decide = async (path: "approve" | "deny", body: Json) =>
      http(`${sessionUrl}/${path}`, {
        method: "POST",
        headers: {
          ...ownerHeadersFor(reviewUrl, config.account, await ownerBearer(config, http, reviewedSource)),
          "content-type": "application/json",
        },
        redirect: "manual",
        body: JSON.stringify(body),
      }).then(asRedirect);
    return {
      artifact: shown,
      shown,
      revision: digest,
      retained: () => Promise.resolve(null),
      finish: (decision, revision) =>
        decision === "approve"
          ? decide("approve", {
              review_digest: revision,
              ...(choicesBody ? { owner_choices: choicesBody } : {}),
              ...(conditionsBody ? { owner_conditions: conditionsBody } : {}),
            })
          : decide("deny", {}),
    };
  };
}

/** The members of the server's review model that the page must show the same way; the model is what the page is read against. */
function modelFacts(terms: AuthorizationReviewTerms): Json {
  return {
    accessMode: terms.accessMode,
    purposeCode: terms.purposeCode,
    streams: terms.streams.map(({ name, fields, instance_ids, required_fields }) => ({
      name,
      fields: [...fields].sort(),
      instance_ids: [...instance_ids].sort(),
      required_fields: [...required_fields].sort(),
    })),
  };
}

/** The entry through which the owner's page takes a client's request. */
const ACCOUNT_PUSH_ENTRY = "Account pushed authorization request route (POST /api/pdpp/par)";

/** What the owner's page showed when it would not let the owner approve, keyed by the stop the decision threw. */
const ownerPageRefusals = new WeakMap<object, { reason: string; url: string }>();

/** Controls the owner's choice reached that the page shows ticked and locked, keyed by the review that page showed. */
const lockedReviews = new WeakMap<object, readonly LockedField[]>();

/**
 * The owner's review and decision. On the owner's page when the page can show the request, else on the JSON route.
 * The page's review is the one the suite reads and decides; the JSON route's review of the session the client's request
 * opened is read beside it, and any difference between the two is kept in pages/index.json.
 */
function ownerReview(config: VanaFamilyConfig, http: Fetch, sessions: SessionSources, lockedIsOutcome = false) {
  const followed = ownerReviewOrReturn(config, http, sessions, lockedIsOutcome);
  return async (location: string, choice?: AuthorizationOwnerChoice): Promise<AuthorizationReview | null> => {
    const reached = await followed(location, choice, false);
    // Only a caller that asked to follow the page's "Return to the app" is given the callback answer.
    return reached instanceof Response ? null : reached;
  };
}

/**
 * The same review, and, when the owner's page shows no review but offers "Return to the app", the callback the client's
 * browser lands on if it takes it (a Response: the client's terminal answer). `followRefusal` asks for that.
 */
function ownerReviewOrReturn(config: VanaFamilyConfig, http: Fetch, sessions: SessionSources, lockedIsOutcome = false) {
  const json = jsonOwnerReview(config, http, sessions);
  return async (
    location: string,
    choice: AuthorizationOwnerChoice | undefined,
    followRefusal: boolean
  ): Promise<AuthorizationReview | Response | null> => {
    const entrySession = sessionOf(new URL(location));
    const opened = sessions.get(entrySession);
    const page = config.page;
    // The page has no retention control, so a retention proposal is made on the owner routes the page itself calls.
    if (!(page && opened) || (choice as ProposedChoice | undefined)?.retention !== undefined) {
      return json(location, choice);
    }
    const outcome = await page.open(opened.parameters, choice, followRefusal, lockedIsOutcome);
    if (outcome.kind === "unreachable") {
      if (outcome.returned !== undefined) {
        page.note({ path: "page", entrySession, decision: `the page showed no review and "Return to the app" sent the browser to the app (${outcome.reason})` });
        return new Response(null, { status: 302, headers: { location: outcome.returned } });
      }
      page.note({ path: "json-fallback", entrySession, reason: outcome.reason });
      const viaRoute = await json(location, choice);
      // Account's refusal of the pushed request is kept beside the JSON route's review, so each entry is judged apart.
      return viaRoute && outcome.pushRefusal
        ? { ...viaRoute, entryRefusals: [{ entry: ACCOUNT_PUSH_ENTRY, ...outcome.pushRefusal }] }
        : viaRoute;
    }
    const { review: shownByPage } = outcome;
    const pageReview = object(shownByPage.envelope.review ?? shownByPage.envelope.recovery);
    const digest = text(pageReview.review_digest);
    if (!digest) {
      page.note({ path: "json-fallback", entrySession, reason: "the page's review carried no review digest" });
      return json(location, choice);
    }
    const model = vanaReviewTerms(pageReview);
    // The whole final review is read for prevention wording, not only the sections the page names.
    const observedPage = {
      ...shownByPage.observed,
      otherDisclosureWording: otherDisclosureWording(shownByPage.html, shownByPage.observed),
    };
    const { terms, differences } = termsFromPage(model, observedPage);
    // The same session's review on the JSON route, for the comparison: what the page showed against what the route carries.
    const viaJson = await json(location).catch(() => null);
    const routeDifferences =
      viaJson?.shown && JSON.stringify(modelFacts(viaJson.shown)) !== JSON.stringify(modelFacts(model))
        ? [`the entry session's JSON review differs from the page session's: ${JSON.stringify(modelFacts(viaJson.shown))} against ${JSON.stringify(modelFacts(model))}`]
        : [];
    page.note({
      path: "page",
      entrySession,
      pageSession: shownByPage.session,
      pageNumber: shownByPage.record.seq,
      differences: [...differences, ...routeDifferences],
    });
    // What the page shows of the client's claims and the requester; the review model's own claims and metadata are the artifact's.
    const fromPage = presentationFromPage(shownByPage.html);
    const attributed = object(pageReview.client_claims).attributed_to;
    const bound =
      terms.clientClaims && fromPage.claimPresentation
        ? {
            claimPresentation: {
              ...fromPage.claimPresentation,
              claim: terms.clientClaims.join("\n"),
              attributedTo: typeof attributed === "string" ? attributed : null,
            },
          }
        : {};
    const lockedHere = shownByPage.locked ?? [];
    const pageReviewResult: AuthorizationReview = {
      artifact: { ...terms, ...bound },
      shown: { ...terms, ...fromPage },
      revision: digest,
      renderedHtml: shownByPage.html,
      // The mode is the page's own words; the page's prose is not tagged with a language beyond the document's.
      displayedAccessMode: { language: null, mode: accessModeOf(shownByPage.observed.accessMode) },
      retained: () => Promise.resolve(null),
      finish: async (decision, revision) => {
        if (revision !== digest) {
          // The owner's page cannot send a digest it did not show; the exchange is made on the JSON route.
          if (!viaJson) {
            throw stop.control("owner-review.json-digest", "An owner review the JSON route shows, to decide with a digest the page did not show");
          }
          return viaJson.finish(decision, revision);
        }
        const decided = await shownByPage.decide(decision);
        if (decided.kind === "redirect") {
          const response = new Response(null, { status: 302, headers: { location: decided.location } });
          const final = finalApprovalReview(decided);
          if (final !== undefined) {
            if (final === null) {
              approvedReviewTerms.set(response, null);
            } else {
              const finalModel = object(final.envelope.review ?? final.envelope.recovery);
              const observed = {
                ...final.observed,
                otherDisclosureWording: otherDisclosureWording(final.html, final.observed),
              };
              const { terms } = termsFromPage(vanaReviewTerms(finalModel), observed);
              const presentation = presentationFromPage(final.html);
              const attributedTo = object(finalModel.client_claims).attributed_to;
              const claims =
                terms.clientClaims && presentation.claimPresentation
                  ? { claimPresentation: {
                      ...presentation.claimPresentation,
                      claim: terms.clientClaims.join("\n"),
                      attributedTo: typeof attributedTo === "string" ? attributedTo : null,
                    } }
                  : {};
              approvedReviewTerms.set(response, { shown: { ...terms, ...presentation }, artifact: { ...terms, ...claims } });
            }
          }
          return response;
        }
        if (decided.kind === "answered") {
          const answer = new Response(decided.body, { status: decided.status, headers: { "content-type": "application/json" } });
          if (decided.request) {
            answeredRequests.set(answer, decided.request);
          }
          return answer;
        }
        if ((decided.kind === "blocked" || decided.kind === "owner-page-refused-approval") && choice !== undefined && declinesEveryStream(choice)) {
          // The owner declined every stream. The page then disables Approve and tells the owner to deny the request,
          // so the owner's decision is the page's own deny control, on a fresh page session for the same request.
          const again = await page.open(opened.parameters, choice);
          if (again.kind === "review") {
            const denied = await again.review.decide("decline");
            if (denied.kind === "redirect") {
              page.note({ path: "page", entrySession, decision: "deny: the page offers no approval of zero streams" });
              return new Response(null, { status: 302, headers: { location: denied.location } });
            }
          }
        }
        if (decided.kind === "blocked" && viaJson && choice === undefined) {
          // The page's own checks keep this owner from deciding on it (for example a time bound it will not accept),
          // though the server takes the decision. The decision is made on the JSON route, on the session the client's
          // request opened, and the review index says so.
          page.note({ path: "json-fallback", entrySession, decision: decided.reason });
          return viaJson.finish(decision, viaJson.revision);
        }
        if (decided.kind === "owner-page-refused-approval") {
          // The page the product served would not let the owner approve, and said why: that is the product's answer.
          // Callers that read a Response see the control stop as before; the selection fixture reads the refusal.
          const refused = stop.control("owner-decision.page", `The owner page disabled Approve: ${decided.reason} (${decided.url})`);
          ownerPageRefusals.set(refused, { reason: decided.reason, url: decided.url });
          throw refused;
        }
        throw stop.control("owner-decision.page", `An owner decision the page carried to the app (${decided.reason})`);
      },
    };
    // No explanation is reported only when nothing else on the page speaks of preventing disclosure either.
    if (lockedHere.length > 0) {
      lockedReviews.set(pageReviewResult, lockedHere);
      page.note({ path: "page", entrySession, pageSession: shownByPage.session, locked: lockedHere });
    }
    if (observedPage.heldDataSectionHasControls === false && observedPage.otherDisclosureWording.length === 0) {
      reviewsWithoutExplanation.add(pageReviewResult);
    }
    return pageReviewResult;
  };
}

/**
 * Page reviews whose rendered "After access ends" section carries no link, button or disclosure and whose page says nothing else of preventing disclosure, read on the page the
 * owner saw. Only these reviews are reported to the suite as offering no linked explanation.
 */
const reviewsWithoutExplanation = new WeakSet<object>();

type Fetch = typeof fetch;

const REVIEW_SUFFIX = /\/review$/u;

const METADATA_PATH = "/.well-known/oauth-authorization-server/pdpp/v1";
const DATA_ACCESS_TYPE = "https://pdpp.dev/data-access";
/** 4xx answers that concern the caller, the route or the load, not the document submitted. */
/** The owner bearer the server mints from its boot credential, scoped to one source (default: the deployment's). */
async function ownerBearer(config: VanaFamilyConfig, http: Fetch, sourceId: string = config.sourceId): Promise<string> {
  return await requireOwnerToken(config.baseUrl, config.ownerBootstrapToken, sourceId, http);
}

/**
 * The source each owner session of one run was asked for: the owner's review needs a token for that source.
 * One map per set of families, so a run never reads another run's sessions.
 */
interface SessionRecord {
  /** What the client's request sent when the session was opened. */
  readonly parameters: Readonly<Record<string, unknown>>;
  readonly source: string;
}
type SessionSources = Map<string, SessionRecord>;

/**
 * RFC 7662 observation through the server's co-located introspection route. The owner's token is scoped to one source
 * and the server answers a token of another source "inactive", so the token under test is asked about with the owner's
 * token of its own source: the deployment's source first, then each source this run opened a session for. The first
 * active answer is the token's; when no source's token finds it active, the deployment's source's answer stands.
 */
function introspector(config: VanaFamilyConfig, http: Fetch, sessions: SessionSources) {
  const url = `${config.baseUrl}/pdpp/v1/introspect`;
  const ask = async (token: string, sourceId: string) => {
    const owner = await ownerBearer(config, http, sourceId);
    const response = await adapterStep(
      "introspect",
      () =>
        http(url, {
          method: "POST",
          headers: { authorization: `Bearer ${owner}`, "content-type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ token }).toString(),
        }),
      { request: { method: "POST", url } }
    );
    return await response.json();
  };
  return async (token: string): Promise<unknown> => {
    const first = await ask(token, config.sourceId);
    if (object(first).active === true) {
      return first;
    }
    const others = new Set([...sessions.values()].map(({ source }) => source));
    others.delete(config.sourceId);
    for (const sourceId of others) {
      // biome-ignore lint/performance/noAwaitInLoops: the next source is asked only when this one's token finds the token inactive
      const answer = await ask(token, sourceId);
      if (object(answer).active === true) {
        return answer;
      }
    }
    return first;
  };
}

/**
 * The introspection route asked by the client itself: the token and the public client's `client_id`, with no
 * owner or RS credential. Whatever the server answers, refusal included, is what a client receives there.
 */
function clientIntrospector(config: VanaFamilyConfig, http: Fetch) {
  return async (token: string): Promise<{ status: number; body: unknown }> => {
    const response = await http(`${config.baseUrl}/pdpp/v1/introspect`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ token, client_id: config.clientId }).toString(),
    });
    return { status: response.status, body: await response.json().catch(() => undefined) };
  };
}

async function approveTokenRequest(
  config: VanaFamilyConfig,
  http: Fetch,
  sessions: SessionSources,
  url: string,
  choice?: TokenOwnerChoice
) {
  if (choice?.expiresAt !== undefined) {
    throw stop.control("owner-review.expiry", "An owner review control that sets the grant expiry");
  }
  const endpoint = new URL(`${config.baseUrl}/pdpp/v1/authorize`);
  const authorization = new URL(url);
  if (authorization.origin !== endpoint.origin || authorization.pathname !== endpoint.pathname) {
    throw stop.input("authorization-endpoint", "The Personal Server's owner-session authorization endpoint");
  }
  if (!authorization.searchParams.has("authorization_details")) {
    throw stop.input("authorization-details", "Authorization details for the owner session");
  }
  const opened = await openOwnerSession(config, http, sessions, new Request(authorization));
  const location = opened.headers.get("location");
  if (opened.status !== 302 || !location) {
    // The product's own answer to the request that opens the owner session, passed through unchanged.
    throw new ProductAnswer("authorization.submit", {
      status: opened.status,
      body: await opened.clone().json().catch(() => undefined),
      headers: opened.headers,
      request: { method: "POST", url: `${config.baseUrl}/pdpp/v1/authorize` },
      ...sentDetail(opened),
    });
  }
  const review = await ownerReview(config, http, sessions)(location);
  if (!review) {
    throw stop.control("owner-review.digest", "An owner review with the approval digest for token setup");
  }
  const approved = await review.finish("approve", review.revision);
  return approved.status === 302 ? approved.headers.get("location") : null;
}

/**
 * The lifetime of an access token the measured server issues, in seconds: the launch's setting
 * (PDPP_VANA_ACCESS_TOKEN_TTL_SECONDS, vana-ps-clock-process.ts), else the shipped 3600.
 */
function accessTokenSeconds(env: NodeJS.ProcessEnv = process.env): number {
  const set = Number(env.PDPP_VANA_ACCESS_TOKEN_TTL_SECONDS);
  return Number.isFinite(set) && set > 0 ? set : 3600;
}

/**
 * advanceTo as a real wait: the run sleeps until the target time on the real clock and never moves it. A target later
 * than one access-token lifetime plus 60 s from now is refused as a missing control, so no case judges a moment the run
 * did not reach.
 */
export function realWaitUntil(env: NodeJS.ProcessEnv = process.env): (time: number) => Promise<void> {
  return async (time) => {
    const wait = time - Date.now();
    const cap = (accessTokenSeconds(env) + 60) * 1000;
    if (wait > cap) {
      throw stop.control(
        "tokens.controls.advanceTo",
        `A clock that reaches ${Math.round(wait / 1000)} s ahead (the server's clock is the real one; a wait is limited to its access-token lifetime plus 60 s, ${cap / 1000} s)`
      );
    }
    if (wait > 0) {
      await new Promise((done) => setTimeout(done, wait));
    }
  };
}

function tokenFamily(config: VanaFamilyConfig, http: Fetch, sessions: SessionSources): TokenLifecycleFamily {
  return {
    kind: "tokens",
    limits: VANA_SERVER_LIMITS,
    authorizationEntry: "direct",
    // Vana's client entry is the owner-session route (POST /pdpp/v1/authorize, JSON); it publishes no PAR endpoint, and its
    // answer to the client's request, a refusal included, goes back as the product gave it.
    request: (request) => openOwnerSession(config, http, sessions, request),
    approve: (url, choice) => approveTokenRequest(config, http, sessions, url, choice),
    client: { id: config.clientId, redirectUri: config.redirectUri, authentication: "public" },
    // The launcher registers this client with a 20 s grant lifetime (scripts/vana-target.sh), on the same server.
    expiryClient: { id: LIFECYCLE_EXPIRY_CLIENT_ID, redirectUri: config.redirectUri, authentication: "public" },
    introspect: introspector(config, http, sessions),
    introspectAsClient: clientIntrospector(config, http),
    legacyGrantIdForSetup: ({ grant_id }) => (typeof grant_id === "string" && grant_id ? grant_id : undefined),
    metadataUrl: `${config.baseUrl}${METADATA_PATH}`,
    ordinaryDetail: {
      type: DATA_ACCESS_TYPE,
      source: { id: config.sourceId },
      purpose_code: config.purposeCode,
      access_mode: "continuous",
      streams: [{ name: config.stream.name, fields: [...config.stream.fields] }],
    },
    read: (token) =>
      http(`${config.baseUrl}/v1/streams/${encodeURIComponent(config.stream.name)}/records?limit=1`, {
        headers: { authorization: `Bearer ${token}`, [PDPP_VERSION_HEADER]: CORE_HTTP_VERSION },
      }),
    // The main server does not expose crash or restart controls. Disposable fixtures run on the product's real clock;
    // neither the main server nor a disposable fixture supplies a clock advance.
    controls: {
      advanceTo: realWaitUntil(),
      endGrant: (grantId, disposition) => endGrant(config, http, sessions, grantId, disposition),
      endGrants: (grantIds, disposition) => endGrants(config, http, sessions, grantIds, disposition),
      disableLifecycleToken: (token) => disableLifecycleToken(config, http, sessions, token),
    },
    observeOwnerErasureConfirmation: vanaErasureConfirmation(ownerEndingRoutes(config, http, sessions)),
    observeOwnerReceiptView: vanaOwnerReceiptView(ownerEndingRoutes(config, http, sessions)),
    openOwnerLifecycle: openVanaOwnerLifecycle,
  };
}

/** The owner's ending routes as the families use them: the same sources and token scoping as the kit's owner ending. */
function ownerEndingRoutes(config: VanaFamilyConfig, http: Fetch, sessions: SessionSources): OwnerEndingRoutes {
  return {
    baseUrl: config.baseUrl,
    end: (grantId, disposition, servedBy) => endGrant(config, http, sessions, grantId, disposition, servedBy),
    http,
    ownerFor: (sourceId) => ownerBearer(config, http, sourceId),
    sources: () => [...new Set([config.sourceId, ...[...sessions.values()].map(({ source }) => source)])],
  };
}

/**
 * The owner's route for disabling a client's tokens for lifecycle use. It names a client and grants, so it
 * disables every token of the grant the presented token belongs to, not that one token alone.
 */
async function disableLifecycleToken(config: VanaFamilyConfig, http: Fetch, sessions: SessionSources, token: string) {
  const inspection = (await introspector(config, http, sessions)(token)) as { active?: unknown; grant_id?: unknown; client_id?: unknown };
  if (inspection.active !== true || typeof inspection.grant_id !== "string" || typeof inspection.client_id !== "string") {
    throw new ProductAnswer("introspect", {
      status: 200,
      body: inspection,
      request: { method: "POST", url: `${config.baseUrl}/pdpp/v1/introspect` },
    });
  }
  const owner = await ownerBearer(config, http);
  const url = `${config.baseUrl}/pdpp/v1/owner/lifecycle/disable-tokens`;
  const response = await http(url, {
    method: "POST",
    headers: { authorization: `Bearer ${owner}`, "content-type": "application/json" },
    body: JSON.stringify({ client_id: inspection.client_id, grant_ids: [inspection.grant_id] }),
  });
  if (!response.ok) {
    throw new ProductAnswer("disableLifecycleToken", {
      status: response.status,
      body: await response.json().catch(() => undefined),
      request: { method: "POST", url },
    });
  }
}

/**
 * The owner ends a grant through the server's owner revocation route (POST /pdpp/v1/revoke), which takes
 * the owner's disposition for the data the client holds ("keep" or "delete"). The token must be scoped to
 * the grant's source and the server refuses another with 403, so the deployment's source is tried first,
 * then each source this run opened a session for.
 */
/**
 * One owner action that ends several grants (POST /pdpp/v1/owner/grants/end), answered as the product answers it. The
 * source is the one that serves the first grant; every grant of the action belongs to the same client and source.
 */
async function endGrants(
  config: VanaFamilyConfig,
  http: Fetch,
  sessions: SessionSources,
  grantIds: readonly string[],
  disposition: "keep" | "delete"
): Promise<{ readonly status: number; readonly body: unknown }> {
  const known = [...new Set([config.sourceId, ...[...sessions.values()].map(({ source }) => source)])];
  const first = grantIds[0];
  const serving =
    first === undefined
      ? undefined
      : await ownerSourceServing(config.baseUrl, http, first, known, (id) => ownerBearer(config, http, id));
  const owner = await ownerBearer(config, http, serving);
  const response = await http(`${config.baseUrl}/pdpp/v1/owner/grants/end`, {
    method: "POST",
    headers: { authorization: `Bearer ${owner}`, "content-type": "application/json" },
    body: JSON.stringify({ action: "revoke", grant_ids: grantIds, disposition }),
  });
  return { status: response.status, body: await response.json().catch(() => undefined) };
}

async function endGrant(
  config: VanaFamilyConfig,
  http: Fetch,
  sessions: SessionSources,
  grantId: string,
  disposition: "keep" | "delete",
  servedBy?: string
) {
  let answered = 0;
  let answeredBody: unknown;
  const known = [...new Set([config.sourceId, ...[...sessions.values()].map(({ source }) => source)])];
  // A review the owner route already served for this grant names the source; otherwise the product answers a grant
  // outside a token's source 404, so the source is found with a read first (vana-fan-f34.ts).
  const serving = servedBy ?? (await ownerSourceServing(config.baseUrl, http, grantId, known, (id) => ownerBearer(config, http, id)));
  for (const sourceId of serving === undefined ? known : [serving]) {
    // biome-ignore lint/performance/noAwaitInLoops: the next source is tried only when this one's token is refused
    const owner = await ownerBearer(config, http, sourceId);
    const response = await http(`${config.baseUrl}/pdpp/v1/revoke`, {
      method: "POST",
      headers: { authorization: `Bearer ${owner}`, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_id: grantId, disposition }).toString(),
    });
    answered = response.status;
    // Only the server's 403 (a token scoped to another source) moves on to the next source. A 404 is passed through
    // with its status and body: the server answers "grant not found" for a grant outside the token's scope and for one
    // it does not hold alike (lifecycle.ts:1620-1621), so the body cannot prove a visibility race, and trying other
    // sources after a 404 could let an acknowledgment under different authority hide the refusal under test.
    if (response.status === 403) {
      continue;
    }
    const body = (await response.json().catch(() => undefined)) as { status?: unknown } | undefined;
    if (response.ok && body?.status === "revoked") {
      return;
    }
    answeredBody = body;
    break;
  }
  // The server's own answer to the owner's revocation, passed through unchanged (a refusal by every source's token
  // is the last 403).
  throw new ProductAnswer("revokeGrant", {
    status: answered,
    body: answeredBody,
    request: { method: "POST", url: `${config.baseUrl}/pdpp/v1/revoke` },
  });
}

const ENTRY_FILE = new URL("../vana-entry.json", import.meta.url);

/**
 * Quality ruling (a): the PAR recommendation is measured through Account, the product's pushed-request entry. The Personal
 * Server's own metadata names no pushed endpoint and Account publishes no authorization-server metadata, so the kit
 * declares Account's route as that member when, and only when, the run is in Account entry mode and its entry file sets
 * `declarePushedAuthorization` (a run of the PAR case alone: the member makes every other case offer pushed entry too).
 */
function pushedEndpointDeclaredFor(config: VanaFamilyConfig): string | undefined {
  if (!config.account || entryMode() !== "account") {
    return;
  }
  try {
    const file = JSON.parse(readFileSync(ENTRY_FILE, "utf8")) as { declarePushedAuthorization?: unknown };
    return file.declarePushedAuthorization === true ? `${config.account.origin}/api/pdpp/par` : undefined;
  } catch {
    return;
  }
}

/** The product's metadata as served, plus the declared member; a response header names the member so the record shows it. */
export async function declarePushedEndpoint(http: Fetch, request: Request, endpoint: string): Promise<Response> {
  const response = await http(request);
  const body: unknown = response.status === 200 ? await response.clone().json().catch(() => undefined) : undefined;
  if (typeof body !== "object" || body === null || Array.isArray(body) || "pushed_authorization_request_endpoint" in body) {
    return response;
  }
  const headers = new Headers(response.headers);
  headers.delete("content-length");
  headers.delete("content-encoding");
  headers.set("x-kit-declared-member", "pushed_authorization_request_endpoint");
  return new Response(JSON.stringify({ ...body, pushed_authorization_request_endpoint: endpoint }), {
    status: response.status,
    headers,
  });
}

/**
 * Hosted client identities for AS-50a: three client ID documents (a valid one, one whose own client_id names another
 * document, one for the policy case) served from this machine through a public quick tunnel the launch names
 * (PDPP_VANA_CLIENT_DOCUMENT_TUNNEL). Undefined when no tunnel is named. The tunnel is closed by the adapter's teardown.
 */
async function openHostedClients(
  config: VanaFamilyConfig
): Promise<NonNullable<AuthorizationFamily["hostedClients"]> | undefined> {
  const tunnelCommand = process.env.PDPP_VANA_CLIENT_DOCUMENT_TUNNEL;
  if (!tunnelCommand) {
    return;
  }
  const hosted = vanaHostedClientIdentity({
    baseUrl: config.baseUrl,
    ownerToken: () => ownerBearer(config, fetch, config.sourceId).then((token) => token ?? null),
    purposeCode: config.purposeCode,
    sourceId: config.sourceId,
    stream: config.stream,
    tunnelCommand,
  });
  onVanaTeardown(hosted.close);
  const open = hosted.members.openUrlHostedClientDocument;
  if (!open) {
    return;
  }
  const [valid, mismatched, policy] = await Promise.all([open(), open(), open()]);
  if (!(valid && mismatched && policy)) {
    await hosted.close();
    return;
  }
  const document = (clientId: string) =>
    JSON.stringify({ client_id: clientId, client_name: "Conformance hosted client", redirect_uris: [config.redirectUri] });
  valid.setBody(document(valid.url));
  // The identity form is wrong: the document at this address names the valid client's address as its client_id.
  mismatched.setBody(document(valid.url));
  // A well-formed document at its own address; the product's admission policy decides whether this host is admitted.
  policy.setBody(document(policy.url));
  const client = (id: string) => ({ id, redirectUri: config.redirectUri });
  return { valid: client(valid.url), invalid: client(mismatched.url), policyDenied: client(policy.url) };
}

function authorizationFamily(
  config: VanaFamilyConfig,
  http: Fetch,
  sessions: SessionSources,
  selection: { readonly failure: Error | undefined },
  controls: ReturnType<typeof vanaDeclarationBindings>["controls"] &
    Partial<Pick<AuthorizationControls, "identityClient" | "otherSourceInstance" | "publishNextDeclaration" | "setDeclarationLabel" | "setLocalizedDeclarationName" | "setEligibility">>
): AuthorizationFamily {
  const sourceMismatch = (snapshot: { source_id?: unknown }, document: unknown) =>
    typeof document === "object" &&
    document !== null &&
    "source_id" in document &&
    snapshot.source_id !== document.source_id;
  const notRead = async (): Promise<never> => {
    await Promise.resolve();
    throw stop.control(
      "declarations.read",
      "Exact retained declaration read-back (the server retains a snapshot but publishes no route that returns the accepted document)"
    );
  };
  // The declaration as a test input only: the launcher's own copy of the fixture source's document, which names its
  // presets and views. It is not something the product served back and never stands in for `declarations.read`.
  // Spread so the kit still typechecks against a suite that predates the `input` member.
  const declarationInput: { readonly input: (source: string, revision: string) => Promise<unknown> } = {
    input: async (source, revision) => {
      await Promise.resolve();
      const declaration = vanaSelectionDeclaration();
      const own = declaration.source as { id?: unknown };
      return source === own.id && revision === declaration.declaration_version ? declaration : null;
    },
  };
  const authorizationEndpoint = `${config.baseUrl}/pdpp/v1/authorize`;
  const declaredPushedEndpoint = pushedEndpointDeclaredFor(config);
  const review = ownerReview(config, http, sessions);
  const followedReview = ownerReviewOrReturn(config, http, sessions);
  // The responses of the step this family plays, with the exchange really sent for each.
  const played = new WeakMap<Response, string>();
  const playEntry = async (request: Request): Promise<Response> => {
    // The client's own request goes to the advertised endpoint first; the step is played only when it serves none.
    const direct = await http(new Request(request.url, { redirect: "manual" }));
    if (direct.status !== 404 && direct.status !== 405) {
      return direct;
    }
    const response = await openOwnerSession(config, http, sessions, request);
    played.set(
      response,
      `Owner-session authorize route (POST /pdpp/v1/authorize with the owner's token), played in place of Context Gateway: the advertised authorization_endpoint answered the client's GET with HTTP ${direct.status}`
    );
    return response;
  };
  return {
    kind: "authorization",
    // Read when the report is written: the counts are known only after the cases have run.
    get limits(): readonly string[] {
      return [
        ...VANA_SERVER_LIMITS,
        VANA_ENTRY_LIMIT,
        VANA_GRANT_SAMPLE_LIMIT,
        ...(config.page ? pageLimits(config.page) : config.account ? VANA_ACCOUNT_LIMITS : []),
      ];
    },
    authorizationEntry: "direct",
    ...vanaW4Deployment(config.baseUrl),
    client: { id: config.clientId, redirectUri: config.redirectUri },
    declarationAcceptance: VANA_DECLARATION_ACCEPTANCE,
    // Vana's AS keeps no owner language preference and the page has no picker: the priority list is ui_locales alone
    // (vana-ps-page.ts language choice note; Core "Display language").
    ownerLanguagePreference: "unsupported",
    controls,
    ...(config.otherClientId ? { otherClient: { id: config.otherClientId, redirectUri: config.redirectUri } } : {}),
    introspect: introspector(config, http, sessions),
    // The route an owner reads a stream's declaration from, sent with no credential, as an outside client would. A 200
    // that carries the declaration's primary_key shows the declaration is publicly obtainable; a 401, 403 or 404 shows
    // it is not.
    publicDeclaration: (stream) =>
      http(`${config.baseUrl}/v1/streams/${encodeURIComponent(stream)}`, { method: "GET", redirect: "error" }),
    // A client's token reads the stream's records; the owner's token for the fixture source reads the same stream.
    instanceRecords: {
      client: (token, stream) =>
        http(`${config.baseUrl}/v1/streams/${encodeURIComponent(stream)}/records`, {
          headers: { authorization: `Bearer ${token}` },
        }),
      owner: async (stream) =>
        http(`${config.baseUrl}/v1/streams/${encodeURIComponent(stream)}/records`, {
          headers: { authorization: `Bearer ${await ownerBearer(config, http, FIXTURE.source)}` },
        }),
    },
    metadataUrl: `${config.baseUrl}${METADATA_PATH}`,
    narrowing: vanaNarrowing(ownerEndingRoutes(config, http, sessions)),
    request: (request) => {
      if (declaredPushedEndpoint && request.method === "GET" && request.url === `${config.baseUrl}${METADATA_PATH}`) {
        return declarePushedEndpoint(http, request, declaredPushedEndpoint);
      }
      if (selection.failure !== undefined) {
        // The seeding step's own stop or product answer, as it was: the cases that need the fixture name it.
        throw selection.failure;
      }
      const url = new URL(request.url);
      return request.method === "GET" && `${url.origin}${url.pathname}` === authorizationEndpoint
        ? playEntry(request)
        : http(request);
    },
    playedEntry: {
      exchangeOf: (response) => played.get(response),
      sentParameters: (response) => sentFor.get(response),
      missing:
        "A client-reachable authorization entry in the assessed deployment: the advertised authorization_endpoint serves no client GET, and Vana's production entry, Context Gateway, is outside this deployment",
    },
    review: (location, choice) => review(location, choice),
    observeReviewEntry: (location) => followedReview(location, undefined, true),
    ...(config.operatorToken
      ? {
          declarations: {
            submit: (document) => submitDeclarationDocumentTo(config, document),
            // The resource identifier the server publishes for itself (RFC 9728 metadata), as the product states it.
            servedResource: async () => {
              const metadata = await http(`${config.baseUrl}/.well-known/oauth-protected-resource`);
              const body = (await metadata.json().catch(() => undefined)) as { resource?: unknown } | undefined;
              return metadata.status === 200 && typeof body?.resource === "string" ? body.resource : null;
            },
            admit: async (document, protectedResource) => {
              if (protectedResource !== undefined) {
                throw stop.control("declarations.protected-resource", "A protected-resource binding input on declaration admission");
              }
              const submitted = JSON.stringify(document);
              const response = await http(`${config.baseUrl}/pdpp/declarations`, {
                method: "POST",
                headers: { authorization: `Bearer ${config.operatorToken}`, "content-type": "application/json" },
                body: submitted,
              });
              if (response.status === 200) {
                // The Personal Server's route contract (personal-server-ts routes/pdpp-declarations.ts): acceptance
                // is 200 with the snapshot now retained for the key, never a bare 2xx.
                const snapshot = (await response.json().catch(() => undefined)) as
                  | { source_id?: unknown; digest?: unknown; version?: unknown }
                  | null
                  | undefined;
                if (snapshot && sourceMismatch(snapshot, document)) {
                  return "violation";
                }
                // The retained snapshot names the submitted document's own source and version. Its digest is the
                // retained snapshot's: a re-submission of content the registry already holds answers with the
                // earlier digest, so the digest is required to be present, not to equal this submission's hash.
                const declared = (document as { source?: { id?: unknown }; declaration_version?: unknown } | null) ?? {};
                if (
                  typeof snapshot?.source_id === "string" &&
                  snapshot.source_id !== "" &&
                  snapshot.source_id === declared.source?.id &&
                  snapshot.version === declared.declaration_version &&
                  typeof snapshot.digest === "string" &&
                  /^[0-9a-f]{64}$/.test(snapshot.digest)
                ) {
                  return "accepted";
                }
                throw stop.control(
                  "declarations.ack",
                  `A decoded declaration-admission acknowledgment (POST /pdpp/declarations answered ${response.status} without the retained snapshot)`
                );
              }
              // Only a structured 4xx that is not about the caller, route or load judges the document.
              const refusal = (await response.json().catch(() => undefined)) as
                | { error?: unknown; error_description?: unknown }
                | null
                | undefined;
              const refusalCodes = new Set([
                "insecure_scheme",
                "private_address",
                "too_many_redirects",
                "too_large",
                "fetch_failed",
                "invalid_document",
                "digest_mismatch",
                "source_id_mismatch",
                "untrusted_source",
                "declaration_equivocation",
                "unsupported_version",
              ]);
              if (
                response.status === 400 &&
                typeof refusal?.error === "string" &&
                refusalCodes.has(refusal.error) &&
                typeof refusal.error_description === "string" &&
                refusal.error_description.length > 0
              ) {
                return "rejected";
              }
              // Neither accepted nor a structured document refusal: the product's answer, for the suite to attribute.
              throw new ProductAnswer("declarations.admit", {
                status: response.status,
                body: refusal,
                headers: response.headers,
                request: { method: "POST", url: `${config.baseUrl}/pdpp/declarations` },
              });
            },
            read: vanaDeclarationReader({ ...config, http }),
            fetch: notRead,
            ...declarationInput,
          },
        }
      : {}),
  };
}

/** The source-declaration input this deployment cannot supply: no declaration its publisher ships was read. */
export const VANA_DECLARATION_INPUT =
  "A source declaration the deployment's publisher ships (the declarations this run's server boots with are suite fixtures the launcher wrote, so they show nothing about Vana's own declarations)";

/**
 * The server boots only with declarations the suite's launcher writes, and publishes no route that returns a
 * declaration it accepted. A suite fixture is not the deployment's declaration, so every source-declaration record
 * names the missing input instead of judging the suite's own file.
 */
function sourceArtifactsFamily(): SourceArtifactsFamily {
  return {
    kind: "sourceArtifacts",
    limits: [
      "No source declaration Vana publishes was read: the server's declarations are suite fixtures written by the launcher.",
    ],
    get declaration(): unknown {
      throw stop.input("source-declaration", VANA_DECLARATION_INPUT);
    },
  };
}

const sameSet = (a: readonly string[], b: readonly string[]) =>
  a.length === b.length && a.every((item) => b.includes(item)) && b.every((item) => a.includes(item));

/** A sole "*" asks for every field the stream's review lists (Core 6.11-4), so it equals the review's full list. */
const sameFields = (wanted: readonly string[], shown: readonly string[]) =>
  wanted.length === 1 && wanted[0] === "*" ? true : sameSet(wanted, shown);

/** Whether an owner selection is exactly what the review shows: the only choice the consent surface can carry. */
function choiceIsReview(choice: OwnerSelection, shown: AuthorizationReviewTerms): boolean {
  if (choice.proposedCondition !== undefined || choice.proposedRetention !== undefined) {
    return false;
  }
  if (
    !sameSet(
      choice.streams.map(({ name }) => name),
      shown.streams.map(({ name }) => name)
    )
  ) {
    return false;
  }
  return choice.streams.every((wanted) => {
    const row = shown.streams.find(({ name }) => name === wanted.name);
    if (!row) {
      return false;
    }
    const fieldsMatch = wanted.fields === undefined || sameFields(wanted.fields, row.fields);
    const window = row.time_constraint;
    const timeMatches =
      wanted.timeRange === undefined ||
      (window?.since === wanted.timeRange.since && window.until === wanted.timeRange.until);
    return fieldsMatch && timeMatches;
  });
}

/**
 * The owner's narrowing the selection fixture asks for, as the owner's page carries it: each stream the review shows
 * that the selection leaves out is declined, and each stream it keeps names the fields and time bounds it wants. A
 * selection the page has no control for (new terms, a stream the review does not show) is null: it is not offered.
 */
function ownerChoiceFor(choice: OwnerSelection, shown: AuthorizationReviewTerms): ProposedChoice | null {
  // A free-text owner condition has no member on any owner route, so none is sent; a retention proposal has one.
  if (choice.proposedCondition !== undefined) {
    return null;
  }
  if (!choice.streams.every(({ name }) => shown.streams.some((row) => row.name === name))) {
    return null;
  }
  return {
    ...(choice.proposedRetention === undefined ? {} : { retention: { ...choice.proposedRetention } }),
    streams: Object.fromEntries(
      shown.streams.map((row) => {
        const wanted = choice.streams.find(({ name }) => name === row.name);
        if (!wanted) {
          return [row.name, null] as const;
        }
        return [
          row.name,
          {
            ...(wanted.fields !== undefined && !sameFields(wanted.fields, row.fields) ? { fields: wanted.fields } : {}),
            ...(wanted.timeRange === undefined ? {} : { timeRange: wanted.timeRange }),
          },
        ] as const;
      })
    ),
  };
}

type GrantRow = { readonly grant_id: string; readonly client_id?: unknown; readonly [key: string]: unknown };

/** The owner's grants as GET /pdpp/v1/grants lists them (a read of the product's own listing; nothing is written). */
async function ownerGrantRows(config: VanaFamilyConfig, http: Fetch): Promise<readonly GrantRow[]> {
  const response = await http(`${config.baseUrl}/pdpp/v1/grants`, {
    headers: { authorization: `Bearer ${await ownerBearer(config, http, FIXTURE.source)}` },
  });
  const body = (await response.json().catch(() => undefined)) as { grants?: unknown } | undefined;
  if (!(response.ok && Array.isArray(body?.grants))) {
    throw new Error(`The owner's grant listing answered HTTP ${response.status}`);
  }
  return body.grants.filter(
    (row): row is GrantRow => typeof row === "object" && row !== null && typeof (row as GrantRow).grant_id === "string"
  );
}

/**
 * The grants issued for one transaction as the run observed them: any grant in the owner's listing at approval time that
 * the listing did not hold when the transaction opened (issued while the choices were open), then the final grant the
 * token response carries. It is two reads of the product's own listing around the approval, not a journal the product
 * keeps; a grant made and ended between the reads would not appear. Undefined when either read was not made or the
 * token response carried no grant.
 */
export function issuanceJournal(
  before: readonly GrantRow[] | undefined,
  atApproval: readonly GrantRow[] | undefined,
  token: SelectionOutcome
): SelectionDecision["issuance"] | undefined {
  const details = (token.body as { authorization_details?: unknown } | undefined)?.authorization_details;
  const final = Array.isArray(details) && details.length === 1 ? (details[0] as { grant?: unknown } | null)?.grant : undefined;
  if (!(before && atApproval && typeof final === "object" && final !== null)) {
    return;
  }
  const known = new Set(before.map((row) => row.grant_id));
  return [
    ...atApproval
      .filter((row) => !known.has(row.grant_id))
      .map((row) => ({ phase: "choices-unresolved" as const, grant: row })),
    { phase: "approved" as const, grant: final },
  ];
}

/**
 * A decision that ended in a redirect to the client with no code is reported as it was observed (RFC 6749 4.1.2.1): the
 * redirect's status, the Location, and the `error` and `error_description` read from that Location. Nothing is invented:
 * a redirect without an `error` parameter carries no error code.
 */
function redirectOutcome(response: Response, location: string | null, registeredUri: string): SelectionOutcome | undefined {
  if ((response.status !== 302 && response.status !== 303) || location === null) {
    return;
  }
  const { searchParams } = new URL(location, registeredUri);
  const error = searchParams.get("error");
  const description = searchParams.get("error_description");
  return {
    status: response.status,
    redirect: { location, registeredUri },
    ...(error === null ? {} : { errorCode: error, body: { error, ...(description === null ? {} : { error_description: description }) } }),
    request: { method: "GET", url: location, headerNames: [] },
  };
}

/** The page request whose refusal an approval answer carries, so the answer is recorded with its exchange. */
const answeredRequests = new WeakMap<Response, NonNullable<SelectionOutcome["request"]>>();
const approvedReviewTerms = new WeakMap<Response, {
  shown: NonNullable<AuthorizationReview["shown"]>;
  artifact: NonNullable<AuthorizationReview["artifact"]>;
} | null>();

/** The server's own refusal of an owner review it was asked for, as the client-side transaction's outcome. */
type ReviewRefusal = Pick<SelectionOutcome, "status" | "errorCode">;

export function reviewRefusalOf(error: unknown): ReviewRefusal | undefined {
  if (!(error instanceof ProductAnswer) || error.member !== "authorization.review") return undefined;
  if (error.status < 400 || error.status >= 500) return undefined;
  return { status: error.status, ...(error.errorCode ? { errorCode: error.errorCode } : {}) };
}

async function outcomeOf(response: Response, request: SelectionOutcome["request"]): Promise<SelectionOutcome> {
  const body = (await response
    .clone()
    .json()
    .catch(() => undefined)) as unknown;
  const error = typeof body === "object" && body !== null ? (body as { error?: unknown }).error : undefined;
  return {
    status: response.status,
    ...(body === undefined ? {} : { body }),
    ...(typeof error === "string" ? { errorCode: error } : {}),
    ...(request ? { request } : {}),
  };
}

/**
 * The disposable OAuth/RAR selection fixture over this deployment: the client's request opens an owner session
 * (as Context Gateway and the owner's consent surface do), the owner reviews and approves on the same surface the
 * authorization family uses, and the client redeems the code with its PKCE verifier. The only owner choice the
 * surface carries is approving what the review shows; any other choice reads Not verified.
 */
export function vanaSelectionFixture(
  config: VanaFamilyConfig,
  http: Fetch,
  instance: () => string | undefined,
  sessions: SessionSources = new Map(),
  declarationFacts?: ReturnType<typeof vanaDeclarationBindings>["selectionFacts"],
  declarationHooks: Pick<SelectionFixture, "publishNextDeclaration" | "declaredSourceKind" | "logoRender" | "renderInert" | "publicEntry"> = {}
): () => Promise<SelectionFixture | null> {
  return async () => {
    const instanceId = instance();
    if (!instanceId) {
      return null;
    }
    return {
      clientId: config.clientId,
      declarationAcceptance: VANA_DECLARATION_ACCEPTANCE,
      identityClient: async (state) => vanaIdentityClientFor(config, state),
      disclosureTemplate: VANA_DISCLOSURE_TEMPLATE,
      ...(declarationFacts === undefined ? {} : await declarationFacts()),
      ...declarationHooks,
      readTwoStreamFloorDeclaration: vanaTwoStreamFloorReader({ ...config, http }),
      countRecords: vanaCountRecords({ ...config, sourceId: FIXTURE.source, http }),
      instanceId,
      otherSourceInstanceId: () =>
        vanaOtherSourceInstance({
          baseUrl: config.baseUrl,
          clientId: config.clientId,
          redirectUri: config.redirectUri,
          purposeCode: config.purposeCode,
          ownerBearer: (sourceId) => ownerBearer(config, http, sourceId),
          http,
        }),
      submit: async (details, options) => {
        const verifier = randomBytes(32).toString("base64url");
        // A case may ask as another registered client (identityClient); every step below is that client's.
        const askedClientId = options?.clientId ?? config.clientId;
        const opened = await openSession(config, http, sessions, {
          client_id: askedClientId,
          redirect_uri: config.redirectUri,
          response_type: "code",
          state: "synthetic-selection-state",
          code_challenge: createHash("sha256").update(verifier).digest("base64url"),
          code_challenge_method: "S256",
          authorization_details: details,
          ...(options?.clientDisplay ? { client_display: options.clientDisplay } : {}),
        });
        const outcome = await outcomeOf(opened, {
          method: "POST",
          url: `${config.baseUrl}/pdpp/v1/authorize`,
          headerNames: ["authorization", "content-type"],
        });
        const sessionId = (outcome.body as { session_id?: unknown } | undefined)?.session_id;
        if (opened.status !== 201 || typeof sessionId !== "string") {
          return { outcome };
        }
        // The owner's grants before this transaction's approval: what exists then and is not in this list was issued while
        // the owner's choices were still open.
        const baseline = await ownerGrantRows(config, http).catch(() => undefined);
        // `choose` stops the case when the owner's choice would have to untick a control the page locks; `chooseOrLocked`
        // answers with those controls instead, for a case that decides what a locked control means.
        const chooseWith =
          (lockedIsOutcome: boolean) =>
          async (choice?: OwnerSelection): Promise<OwnerSelectionResult | LockedOwnerChoice | null> => {
            const location = reviewLocation(config, sessionId);
            const openReview = ownerReview(config, http, sessions, lockedIsOutcome);
            // The owner's review is where the server may refuse a selection it accepted at the entry: that refusal is the
            // server's answer to the request, not a missing route, so it goes back as the transaction's refusal.
            let reviewRefusal: ReviewRefusal | undefined;
            const decide = async (at: string, ownerChoice?: AuthorizationOwnerChoice) =>
              decidingRun(async () => {
                try {
                  return await openReview(at, ownerChoice);
                } catch (error) {
                  const refusal = reviewRefusalOf(error);
                  if (!refusal) throw error;
                  reviewRefusal = refusal;
                  return null;
                }
              });
            const initial = await decide(location);
            if (reviewRefusal) {
              return { refusal: { outcome: reviewRefusal } };
            }
            if (!initial?.shown) {
              return null;
            }
            let review = initial;
            let shown = initial.shown;
            // No choice: the owner approves the review as presented, the ordinary path with no optional narrowing.
            if (choice !== undefined && !choiceIsReview(choice, initial.shown)) {
              // Account's consent page offers narrowing (optional streams, fields, time bounds): the owner's choice
              // is made on it, and the review that comes back is the one the server resolved for that choice.
              const ownerChoice = ownerChoiceFor(choice, initial.shown);
              if (ownerChoice === null) {
                return null;
              }
              const narrowed = await decide(location, ownerChoice);
              if (reviewRefusal) {
                return { refusal: { outcome: reviewRefusal } };
              }
              if (!narrowed?.shown) {
                return null;
              }
              const locked = lockedReviews.get(narrowed);
              if (locked) {
                // The page offers no way to remove these fields: the owner's narrowing stops there, and the case is told which
                // fields are locked and on which saved page, with no review to approve.
                return { locked: locked.map(({ stream, field, outcome, page }) => ({ stream, field, outcome, page })) };
              }
              review = narrowed;
              shown = narrowed.shown;
            }
            let artifact = review.artifact;
            const selected = {
              review: {
                get shown() {
                  return shown;
                },
                ...(reviewsWithoutExplanation.has(review) ? { openDisclosureExplanation: null } : {}),

                approve: async (): Promise<SelectionDecision | null> => {
                  // The owner's grants as they stand with the choices made and the approval not yet given.
                  const beforeApproval = baseline ? await ownerGrantRows(config, http).catch(() => undefined) : undefined;
                  const approved = await decidingRun(() => review.finish("approve", review.revision)).catch((error: unknown) => {
                    const refusal = typeof error === "object" && error !== null ? ownerPageRefusals.get(error) : undefined;
                    if (refusal) {
                      // Status 0: neither a grant nor a denial happened; the suite decides what the refusal means.
                      return refusal;
                    }
                    throw error;
                  });
                  if (!(approved instanceof Response)) {
                    return { outcome: { status: 0, ownerPageRefusal: approved } };
                  }
                  const finalTerms = approvedReviewTerms.get(approved);
                  // A refreshed approval has to use the review the owner actually saw.
                  // If the page's refreshed response was not captured, the case has no final-review evidence.
                  if (finalTerms === null) return null;
                  if (finalTerms !== undefined) {
                    shown = finalTerms.shown;
                    artifact = finalTerms.artifact;
                  }
                  const location = approved.headers.get("location");
                  const code = approved.status === 302 && location ? new URL(location).searchParams.get("code") : null;
                  if (!code) {
                    return { outcome: redirectOutcome(approved, location, config.redirectUri) ?? (await outcomeOf(approved, answeredRequests.get(approved))) };
                  }
                  const token = await http(`${config.baseUrl}/pdpp/v1/token`, {
                    method: "POST",
                    headers: { "content-type": "application/x-www-form-urlencoded" },
                    body: new URLSearchParams({
                      grant_type: "authorization_code",
                      code,
                      client_id: askedClientId,
                      redirect_uri: config.redirectUri,
                      code_verifier: verifier,
                    }).toString(),
                  });
                  const issued = await outcomeOf(token, {
                    method: "POST",
                    url: `${config.baseUrl}/pdpp/v1/token`,
                    headerNames: ["content-type"],
                  });
                  const refreshToken = (issued.body as { refresh_token?: unknown } | undefined)?.refresh_token;
                  const journal = issuanceJournal(baseline, beforeApproval, issued);
                  return {
                    outcome: issued,
                    ...(journal ? { issuance: journal } : {}),
                    // The ordinary refresh of this grant through the token endpoint, as a client sends it; nothing else is claimed.
                    ...(issued.status === 200 && typeof refreshToken === "string"
                      ? {
                          refresh: async () =>
                            outcomeOf(
                              await http(`${config.baseUrl}/pdpp/v1/token`, {
                                method: "POST",
                                headers: { "content-type": "application/x-www-form-urlencoded" },
                                body: new URLSearchParams({
                                  grant_type: "refresh_token",
                                  refresh_token: refreshToken,
                                  client_id: askedClientId,
                                }).toString(),
                              }),
                              {
                                method: "POST",
                                url: `${config.baseUrl}/pdpp/v1/token`,
                                headerNames: ["content-type"],
                              }
                            ),
                        }
                      : {}),
                  };
                },
              },
            };
            if (review.artifact) {
              Object.defineProperty(selected.review, "artifact", { enumerable: true, get: () => artifact });
            }
            return selected;
          };
        return {
          outcome,
          choose: chooseWith(false) as NonNullable<SelectionSubmission["choose"]>,
          chooseOrLocked: chooseWith(true),
        };
      },
    };
  };
}

/**
 * The families this server can supply from the configuration it was booted with, and the one step
 * that must run before the cases: the resources family seeds its fixture through the server's own routes.
 */
export function vanaFamiliesWithSetup(
  config: VanaFamilyConfig,
  http: Fetch = fetch
): {
  readonly families: Partial<FamilyAdapters>;
  readonly prepare: () => Promise<void>;
  readonly selectionFixture: () => Promise<SelectionFixture | null>;
  /** Adapter members read from the owner's page (src/vana-ps-render.ts); absent when the run drives no page. */
  readonly renderMembers?: Pick<ReturnType<typeof vanaRenderHooks>, "consentDisplayEvidence" | "renderLocalizedConsent">;
} {
  // The resources family has its own declared source; the config's source belongs to the other families.
  const { sourceId: _own, ...rest } = config;
  const resources = vanaResources(rest, http);
  const selection = {
    failure: undefined as Error | undefined,
    instance: undefined as string | undefined,
    declarationRevision: undefined as string | undefined,
  };
  const sessions: SessionSources = new Map();
  const declarations = vanaDeclarationBindings({
    baseUrl: config.baseUrl,
    http,
    ownerBearer: (sourceId) => ownerBearer(config, http, sourceId),
    observedRevision: () => selection.declarationRevision,
    ...(config.readSelectionDeclaration ? { readBootDeclaration: config.readSelectionDeclaration } : {}),
  });
  const published = vanaSelectionDeclarationHooks({
    baseUrl: config.baseUrl,
    http,
    ...(config.operatorToken ? { operatorToken: config.operatorToken } : {}),
  });
  // Owner eligibility is the owner's real connections; a restored one is seeded again and its handle replaces the old.
  const eligibility = vanaEligibility({
    baseUrl: config.baseUrl,
    http,
    ownerBearer: (sourceId) => ownerBearer(config, http, sourceId),
    reseed: async () => {
      selection.instance = await seedVanaSelectionFixture({
        ...config,
        ownerBearer: (sourceId) => ownerBearer(config, http, sourceId),
        http,
      });
    },
  });
  // Without the operator credential no revision can be published; the members are then left unsupplied.
  const publishing = config.operatorToken !== undefined;
  // On a disposable server Account fronts, a private selection variant is the server's own declaration for the source:
  // the connection is the eligible one, and the variant's declaration is published to this server (never the measured one).
  const setEligibility: NonNullable<AuthorizationControls["setEligibility"]> =
    publishing && config.disposableOwnerPage === true
      ? async (value) => {
          const variant = ["declaration-acceptance", "temporal-capability", "view-availability"].includes(value);
          // The base declaration first, so a connection restored below is seeded against a declaration that has the stream.
          await published.arrangeVariant("base");
          await eligibility.controls.setEligibility(variant ? "eligible" : value);
          if (variant) await published.arrangeVariant(value as "declaration-acceptance");
        }
      : eligibility.controls.setEligibility;
  const authorization = authorizationFamily(config, http, sessions, selection, {
    ...declarations.controls,
    setEligibility,
    otherSourceInstance: (clientId: string) =>
      vanaOtherSourceInstance({
        baseUrl: config.baseUrl,
        clientId,
        redirectUri: config.redirectUri,
        purposeCode: config.purposeCode,
        ownerBearer: (sourceId) => ownerBearer(config, http, sourceId),
        http,
      }),
    ...(publishing ? published.controls : {}),
    identityClient: async (state) => vanaIdentityClientFor(config, state),
  });
  // A case that revised the selection source's declaration leaves it revised; undo that before the next case runs.
  // A fresh case starts from an eligible owner: a case that ended with the owner's connection removed (the matched
  // no-instance comparisons stop there when the review is declined) must not leave the next case without one.
  Object.assign(authorization, {
    beforeCase: async () => {
      if (publishing) await published.restore();
      if (selection.failure === undefined) await eligibility.restore();
    },
  });
  const render = config.page
    ? vanaRenderHooks({
        baseUrl: config.baseUrl,
        clientId: config.clientId,
        http,
        open: (parameters) => openSession(config, http, sessions, parameters),
        ...(config.operatorToken ? { operatorToken: config.operatorToken } : {}),
        page: config.page,
        ...(config.logoHost ? { logoHost: config.logoHost } : {}),
        ...(config.artifactDir ? { artifactDir: config.artifactDir } : {}),
        purposeCode: config.purposeCode,
        redirectUri: config.redirectUri,
        review: ownerReview(config, http, sessions),
        reviewLocation: (sessionId) => reviewLocation(config, sessionId),
        sessions,
      })
    : undefined;
  return {
    ...(render
      ? { renderMembers: { consentDisplayEvidence: render.consentDisplayEvidence, renderLocalizedConsent: render.renderLocalizedConsent } }
      : {}),
    families: {
      authorization,
      resources: resources.family,
      tokens: tokenFamily(config, http, sessions),
      sourceArtifacts: sourceArtifactsFamily(),
    },
    prepare: async () => {
      // The selection fixture is the authorization cases' input. A seeding failure is kept and named by
      // those cases; it does not stop the resources family from preparing.
      await seedVanaSelectionFixture({
        ...config,
        ownerBearer: (sourceId) => ownerBearer(config, http, sourceId),
        observedDeclarationRevision: (revision) => {
          selection.declarationRevision = revision;
        },
        http,
      }).then(
        (instance) => {
          selection.instance = instance;
        },
        (error: unknown) => {
          selection.failure =
            error instanceof CaseStop || error instanceof ProductAnswer
              ? error
              : stop.adapterError("The selection fixture could not be seeded.", error);
        }
      );
      await resources.prepare();
      // Hosted client identities need a public tunnel only a launch that names one opens (a standing yes covers AS-50).
      const hostedClients = await openHostedClients(config).catch(() => undefined);
      if (hostedClients) {
        Object.assign(authorization, { hostedClients });
      }
    },
    // A fresh fixture starts from an eligible owner: a case that ended on another state does not carry it forward.
    selectionFixture: async () => {
      // Each case starts from the boot declaration: a case that published a revision (AS-51's selection-v2) must not
      // change what the next case's control is asked to select, whatever order they run in.
      if (publishing) await published.restore();
      if (selection.failure === undefined) {
        await eligibility.restore();
      }
      return await vanaSelectionFixture(config, http, () => selection.instance, sessions, declarations.selectionFacts,
        {
          ...(publishing ? published.hooks : {}),
          ...render?.selection,
          ...(config.account
            ? {
                publicEntry: vanaPublicEntry(
                  { ...config, accountOrigin: config.account.origin },
                  http,
                  eligibility.controls.setEligibility,
                  (sourceId) => ownerBearer(config, http, sourceId)
                ),
              }
            : {}),
        })();
    },
  };
}

/** The families this server can supply. The resources family reads Not verified until its `prepare` has run. */
export function vanaFamilies(config: VanaFamilyConfig, http: Fetch = fetch): Partial<FamilyAdapters> {
  return vanaFamiliesWithSetup(config, http).families;
}
