// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The lifecycle wire trace the suite's "observed" cases read, supplied from the recording proxy's own record of the
// throwaway server's traffic (vana-ps-recording-proxy.ts). Nothing here answers for the product and nothing reaches
// into its code or stored data:
//
//   - The kit acts as the client. It sends ordinary lifecycle requests (queries, and four malformed ones) to the
//     server's published endpoint, disables a token and runs recovery through the owner's ordinary routes. Each goes
//     through the proxy, which keeps the request and the product's answer byte for byte.
//   - Every claim in the trace is read back from that recording: method, URL, form, status and the error the product
//     named. A request's client-side record and its AS-side record are the same exchange (the kit is the client).
//   - Times are the proxy's own clock, one timeline for issuance, disabling, requests and approval. The client's send
//     time is when the request reached the proxy; the product's receipt time is when the proxy forwarded it on. A
//     request the proxy has no forward time for is left out, which makes the trace unusable rather than copied.
//   - The trace uses the observed lifecycle path, strips query values and redacts unknown parameter names.
//   - Only allow-listed OAuth error codes enter the trace; an unrecognized error is a fixed marker.
//   - Credentials enter the trace as SHA-256 digests only; the tokens stay in this module's memory.
//
// Not supplied, because no ordinary route returns it: the AS's retained revocation requests and instruction records
// (needed by the revocation-retry group), proofs and assertions (this server's one client is public and sends none).

import { createHash } from "node:crypto";
import type {
  CredentialControl,
  LifecycleFixture,
  LifecycleForm,
  LifecycleWireTrace,
  RecoveryApproval,
  WireClaims,
} from "@pdpp/conformance-suite";
import { claimsDigest, stop } from "@pdpp/conformance-suite";
import type { RecordedExchange, RecordingProxy } from "./vana-ps-recording-proxy.ts";

const LIFECYCLE_PATH = "/pdpp/v1/grant-lifecycle";
const TOKEN_PATH = "/pdpp/v1/token";
const DISABLE_PATH = "/pdpp/v1/owner/lifecycle/disable-tokens";
const FORM_TYPE = "application/x-www-form-urlencoded";

const sha256 = (text: string) => createHash("sha256").update(text).digest("hex");

/** A credential the kit holds. The token itself never enters the trace. */
export interface KnownCredential {
  readonly token: string;
  readonly kind: Extract<CredentialControl["kind"], "access" | "recovery">;
  readonly clientId: string;
  /** Read from how the product accepted the token request that issued this credential (see issuanceOf). */
  readonly clientType: CredentialControl["clientType"];
  readonly grantIds: readonly string[];
  /** Proxy time at which the token endpoint's answer carrying this token was complete. */
  readonly issuedAt: number;
  readonly disabledAt?: number;
}

/** Private recording correlation, never projected into the trace's CredentialControl. */
type IssuedCredential = KnownCredential & {
  readonly proofBound: boolean;
  readonly issuanceTransactionId: string;
};

export interface RecordingFacts {
  readonly exchanges: readonly RecordedExchange[];
  /** The origin the case addresses, which is the proxy's own. */
  readonly origin: string;
  readonly credentials: readonly KnownCredential[];
  /** No proof-bound credential was issued, so the kit's recorded traffic carries no proof window to judge. */
  readonly proofWindowMs: number;
  readonly approvals: readonly (Omit<RecoveryApproval, "recoveryCredentialId"> & { readonly recoveryToken: string })[];
}

const text = (buffer: Buffer | undefined) => buffer?.toString("utf8") ?? "";

function jsonObject(body: Buffer | undefined): Record<string, unknown> {
  try {
    const value: unknown = JSON.parse(text(body));
    return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

/** The OAuth error codes (RFC 6749 5.2, RFC 9449, RFC 6750) the trace may carry. No other product text enters it. */
const ERROR_CODES: ReadonlySet<string> = new Set([
  "access_denied",
  "insufficient_scope",
  "invalid_client",
  "invalid_dpop_proof",
  "invalid_grant",
  "invalid_request",
  "invalid_scope",
  "invalid_token",
  "server_error",
  "temporarily_unavailable",
  "unauthorized_client",
  "unsupported_grant_type",
  "use_dpop_nonce",
]);

const SAFE_QUERY_NAMES: ReadonlySet<string> = new Set([
  "access_token",
  "grant_id",
  "instruction_id",
  "pdpp_disposition",
  "report",
  "reported_at",
  "retained_until",
  "token",
  "token_type_hint",
]);

/** Called only after the exact lifecycle path matched; arbitrary paths never enter the trace. */
function observedUrl(exchange: RecordedExchange, origin: string): string {
  const at = exchange.path.indexOf("?");
  const path = at === -1 ? exchange.path : exchange.path.slice(0, at);
  const target = `${new URL(origin).origin}${path}`;
  if (at === -1) return target;
  const names = exchange.path.slice(at + 1).split("&").map((part) => {
    const equals = part.indexOf("=");
    const name = equals === -1 ? part : part.slice(0, equals);
    // Decode for the allow-list check only; never reserialize a recognized name or keep an arbitrary one.
    try {
      if (SAFE_QUERY_NAMES.has(decodeURIComponent(name))) return `${name}=`;
    } catch {
      // Malformed escapes may contain arbitrary data too.
    }
    return "__redacted__=";
  });
  return `${target}?${names.join("&")}`;
}

/** A recorded POST whose path, exactly as sent and ignoring the query, is the lifecycle endpoint. */
export const isLifecycleRequest = (exchange: RecordedExchange): boolean =>
  exchange.method === "POST" && exchange.path.split("?")[0] === LIFECYCLE_PATH;

const headerText = (value: string | string[] | undefined) => (Array.isArray(value) ? value.join(", ") : (value ?? ""));

/** The form the client sent, reduced to presence and non-secret values. */
function formOf(exchange: RecordedExchange): { form: LifecycleForm; token: string | undefined } {
  const params = new URLSearchParams(text(exchange.requestBody));
  const only = (name: string) => {
    const values = params.getAll(name);
    return values.length === 1 ? values[0] : undefined;
  };
  const grantIds = params.getAll("grant_id");
  const optional = {
    disposition: only("pdpp_disposition"),
    instructionId: only("instruction_id") || undefined,
    report: only("report"),
    reportedAt: only("reported_at"),
    retainedUntil: only("retained_until"),
    tokenTypeHint: only("token_type_hint"),
  };
  return {
    token: only("token"),
    form: {
      contentType: headerText(exchange.requestHeaders["content-type"]),
      grantIdCount: grantIds.length,
      grantIds,
      instructionIdPresent: Boolean(only("instruction_id")),
      ...Object.fromEntries(Object.entries(optional).filter(([, value]) => value !== undefined)),
    },
  };
}

/**
 * A 200 counts as the product's assessment only when it answers the grant asked for with no per-grant error; an
 * `invalid_grant` entry is the product declining, and is not an accepted request. A refusal counts as decoded only when
 * it is one of the two answers the cases ask for (400 `invalid_request`, 401 `invalid_token`) as the body names it; any
 * other refusal (a 500, an authentication error) is left undecoded.
 */
function decodedAnswer(exchange: RecordedExchange, askedFor: readonly string[]): boolean {
  const body = jsonObject(exchange.responseBody);
  if (exchange.status === 200) {
    const [only, ...rest] = Array.isArray(body.grants) ? (body.grants as unknown[]) : [];
    const entry = typeof only === "object" && only !== null ? (only as Record<string, unknown>) : undefined;
    return rest.length === 0 && entry !== undefined && entry.error === undefined && askedFor.includes(String(entry.grant_id));
  }
  return (
    (exchange.status === 400 && body.error === "invalid_request") || (exchange.status === 401 && body.error === "invalid_token")
  );
}

/** Turn the proxy's record of lifecycle requests into the suite's trace shape. Pure: it reads, never sends. */
export function traceFromRecording(facts: RecordingFacts): LifecycleWireTrace {
  const byToken = new Map(
    facts.credentials.map((credential) => [
      credential.token,
      { credential, id: `${credential.kind}-${sha256(credential.token).slice(0, 12)}` },
    ])
  );
  const controls: CredentialControl[] = facts.credentials.map((credential) => ({
    id: byToken.get(credential.token)?.id ?? "",
    clientId: credential.clientId,
    clientType: credential.clientType,
    grantIds: [...credential.grantIds],
    issuedAt: credential.issuedAt,
    kind: credential.kind,
    tokenSha256: sha256(credential.token),
    ...(credential.disabledAt !== undefined && { disabledAt: credential.disabledAt }),
  }));

  const decisions: LifecycleWireTrace["decisions"][number][] = [];
  const egress: LifecycleWireTrace["egress"][number][] = [];
  for (const exchange of facts.exchanges) {
    if (!isLifecycleRequest(exchange)) continue;
    // Without the proxy's own forward time the product's receipt time is unknown, and no other time stands in for it.
    if (exchange.status === undefined || exchange.respondedAt === undefined || exchange.forwardedAt === undefined) continue;
    const { form, token } = formOf(exchange);
    const known = token === undefined ? undefined : byToken.get(token);
    // A request whose credential the kit never held has no independent credential record, so it cannot be judged.
    if (!known) continue;
    const claims: WireClaims = {
      method: "POST",
      operation: form.report !== undefined || form.disposition !== undefined ? "write" : "query",
      url: observedUrl(exchange, facts.origin),
      form,
    };
    const body = jsonObject(exchange.responseBody);
    const error = typeof body.error === "string" && ERROR_CODES.has(body.error) ? body.error : "unrecognized_error";
    const record = {
      transactionId: `exchange-${exchange.id}`,
      clientId: known.credential.clientId,
      credentialId: known.id,
      claims,
      claimsSha256: claimsDigest(claims),
    };
    egress.push({ ...record, sentAt: exchange.receivedAt });
    decisions.push({
      ...record,
      origin: "ordinary-request",
      receivedAt: exchange.forwardedAt,
      status: exchange.status,
      ...(Object.hasOwn(body, "error") && { error }),
      ...(decodedAnswer(exchange, form.grantIds ?? []) && { decoded: true }),
    });
  }

  return {
    proofWindowMs: facts.proofWindowMs,
    provenance: { captureId: "vana-clock-boot-recording-proxy", origin: "operator-ordinary-traffic", source: "live" },
    controls,
    decisions,
    egress,
    egressClockSkewMs: 0,
    approvals: facts.approvals.flatMap(({ recoveryToken, ...approval }) => {
      const recovery = byToken.get(recoveryToken);
      return recovery ? [{ ...approval, recoveryCredentialId: recovery.id }] : [];
    }),
    // No ordinary route returns the AS's retained revocation requests or its instruction ledger.
    instructions: [],
    retries: [],
    revocations: [],
  };
}

/**
 * The one recorded owner transaction that disabled `grantId` for `clientId`: a POST to the disable route at or after
 * `from` whose own request names that client and grant, and which the product answered 200. Several such records, or
 * none, leave the action unproven (undefined). Returns the record's id and its answer time.
 */
function ownerDisable(
  proxy: RecordingProxy,
  from: number,
  clientId: string,
  grantId: string
): { readonly id: number; readonly respondedAt: number } | undefined {
  const matches = proxy
    .exchanges()
    .slice(from)
    .filter((exchange) => {
      if (exchange.method !== "POST" || exchange.path.split("?")[0] !== DISABLE_PATH || exchange.status !== 200) return false;
      const sent = jsonObject(exchange.requestBody);
      return sent.client_id === clientId && Array.isArray(sent.grant_ids) && sent.grant_ids.includes(grantId);
    });
  const [only] = matches;
  return matches.length === 1 && only?.respondedAt !== undefined ? { id: only.id, respondedAt: only.respondedAt } : undefined;
}

/**
 * The token endpoint's one 200 answer whose parsed JSON `access_token` is exactly `token`, read for what it shows: when
 * it was complete, whether the client authenticated (a client secret, assertion or Authorization header makes it
 * confidential) and whether the credential is proof-bound (a DPoP header or token type). Text that merely contains the
 * token does not count. Undefined when the recording holds no such answer, or more than one, so the issuing
 * transaction is unambiguous; `transactionId` names it.
 */
function issuanceOf(proxy: RecordingProxy, token: string) {
  const matches = proxy
    .exchanges()
    .filter(
      (candidate) =>
        candidate.method === "POST" &&
        candidate.path.split("?")[0] === TOKEN_PATH &&
        candidate.status === 200 &&
        jsonObject(candidate.responseBody).access_token === token
    );
  const [exchange] = matches;
  if (matches.length !== 1 || exchange?.respondedAt === undefined) return undefined;
  const params = new URLSearchParams(text(exchange.requestBody));
  const authenticated =
    exchange.requestHeaders.authorization !== undefined || params.has("client_secret") || params.has("client_assertion");
  const proofBound =
    exchange.requestHeaders.dpop !== undefined || String(jsonObject(exchange.responseBody).token_type).toLowerCase() === "dpop";
  return {
    transactionId: `exchange-${exchange.id}`,
    issuedAt: exchange.respondedAt,
    clientType: authenticated ? ("confidential" as const) : ("public" as const),
    proofBound,
  };
}

const unusable = (detail: string) => stop.fixture("lifecycle-wire-trace-recording", detail);

/** One lifecycle request through the proxy. A request that never got an answer makes the recording unusable. */
async function present(origin: string, fields: readonly (readonly [string, string])[]): Promise<void> {
  try {
    const reply = await fetch(new URL(LIFECYCLE_PATH, origin), {
      method: "POST",
      headers: { "content-type": FORM_TYPE },
      body: new URLSearchParams(fields.map(([name, value]) => [name, value])).toString(),
    });
    await reply.arrayBuffer();
  } catch (error) {
    throw unusable(`A lifecycle request did not reach the server (${error instanceof Error ? error.message : "transport error"}).`);
  }
}

const OWNER_LABEL = "owner";

/**
 * Drive the clock boot's own routes as the client and owner would, then read the recording. Two grants are issued: A is
 * disabled before its token is ever presented, then recovered; B stays live and carries the malformed requests.
 * A route that fails, or an answer the recording does not hold, makes the whole trace unusable (the cases are not run,
 * with the reason). It never becomes an empty trace, which a case would read as the feature being absent.
 */
async function driveAndRecord(
  process: { readonly baseUrl: string; readonly proxy: RecordingProxy },
  fixture: LifecycleFixture
): Promise<LifecycleWireTrace> {
  const { baseUrl: origin, proxy } = process;
  const { disableToken, introspect, recover, read } = fixture;
  const inventory = fixture.recoveryProbe?.inventory;
  if (!(disableToken && introspect && recover && read && inventory))
    throw unusable("The fixture lacks the owner's disable, recovery, inventory or ordinary read route.");
  const [lostGrant, liveGrant] = [await fixture.issue({}), await fixture.issue({})];
  if (!(lostGrant && liveGrant)) throw unusable("The server issued no two grants for the scenario.");
  const [lost, live] = [lostGrant, liveGrant];

  /** The grant and client the product reports for a token it calls active; anything else is unusable. */
  const reported = async (token: string) => {
    const answer = jsonObject(Buffer.from(JSON.stringify((await introspect(token)) ?? null)));
    if (answer.active !== true || typeof answer.grant_id !== "string" || typeof answer.client_id !== "string")
      throw unusable("The server did not report an active token's grant and client.");
    return { grantId: answer.grant_id, clientId: answer.client_id };
  };
  const credential = async (
    token: string,
    kind: KnownCredential["kind"],
    disabledAt?: number
  ): Promise<IssuedCredential> => {
    const issuance = issuanceOf(proxy, token);
    if (!issuance) throw unusable("The recording holds no token answer that issued a credential.");
    const { grantId, clientId } = await reported(token);
    return {
      token,
      kind,
      clientId,
      clientType: issuance.clientType,
      grantIds: [grantId],
      issuedAt: issuance.issuedAt,
      proofBound: issuance.proofBound,
      issuanceTransactionId: issuance.transactionId,
      ...(disabledAt !== undefined && { disabledAt }),
    };
  };
  const liveCredential = await credential(live.accessToken, "access");
  const lostBeforeDisable = await credential(lost.accessToken, "access");
  const tokenB = live.accessToken;
  const grantB = liveCredential.grantIds[0] ?? live.grantId;
  // Only what the scenario drove from here on is judged, never earlier traffic with a known token.
  const start = proxy.exchanges().length;

  // The accepted request, and each isolated defect: a repeated grant_id, no grant_id, an unknown hint, and both writes.
  // The both-writes request's time is the product's own issuance time, so the two writes are its only defect.
  await present(origin, [["token", tokenB], ["grant_id", grantB]]);
  await present(origin, [["token", tokenB], ["grant_id", grantB], ["grant_id", grantB]]);
  await present(origin, [["token", tokenB]]);
  await present(origin, [["token", tokenB], ["grant_id", grantB], ["token_type_hint", "not-a-hint"]]);
  await present(origin, [
    ["token", tokenB],
    ["grant_id", grantB],
    ["report", "received"],
    ["pdpp_disposition", "delete"],
    ["instruction_id", "wire-trace-instruction"],
    ["reported_at", new Date(liveCredential.issuedAt).toISOString()],
  ]);

  // The owner disables A's tokens before A's token is ever presented; the client then presents it.
  const mark = proxy.exchanges().length;
  await disableToken(lost.accessToken);
  const disable = ownerDisable(proxy, mark, lostBeforeDisable.clientId, lostBeforeDisable.grantIds[0] ?? lost.grantId);
  if (disable === undefined)
    throw unusable("The recording holds no single 200 answer from the owner's disable route for this client and grant.");
  const disabledAt = disable.respondedAt;
  const credentials: IssuedCredential[] = [
    liveCredential,
    { ...lostBeforeDisable, disabledAt },
  ];
  await present(origin, [["token", lost.accessToken], ["grant_id", lostBeforeDisable.grantIds[0] ?? lost.grantId]]);

  // Recovery as the owner approves it: the owner asks for the lost grant, the product answers with a credential, and the
  // grant that credential covers is what the product reports for it. A recovery that fails leaves the trace unusable.
  const before = await inventory(OWNER_LABEL, lostBeforeDisable.clientId);
  const recovered = await recover(lostBeforeDisable.clientId, [lostBeforeDisable.grantIds[0] ?? lost.grantId]);
  const answer = jsonObject(Buffer.from(JSON.stringify(recovered?.body ?? null)));
  if (recovered?.status !== 200 || typeof answer.access_token !== "string")
    throw unusable(`The owner's recovery did not return a credential (status ${recovered?.status ?? "none"}).`);
  const token = answer.access_token;
  const after = await inventory(OWNER_LABEL, lostBeforeDisable.clientId);
  const readStatus = await read(token, lostBeforeDisable.clientId);
  const recovery = await credential(token, "recovery");
  credentials.push(recovery);
  const approvals: RecordingFacts["approvals"][number][] = [
    {
      approvalId: `recovery-${sha256(token).slice(0, 12)}`,
      // What the owner approved is the request the owner made; what the credential covers is the product's answer above.
      approvedGrantIds: [...lostBeforeDisable.grantIds],
      clientId: lostBeforeDisable.clientId,
      dataGrantIdsCreated: after.filter((id) => !before.includes(id)),
      issuedAt: recovery.issuedAt,
      readAuthority: readStatus === 200,
      recoveryToken: token,
      refreshTokenIssued: typeof answer.refresh_token === "string",
    },
  ];
  await present(origin, [["token", token], ["grant_id", recovery.grantIds[0] ?? ""]]);

  // The kit sends no proof and no client assertion, so a proof-bound credential could not be judged here.
  if (credentials.some((held) => held.proofBound)) throw unusable("A credential was issued bound to a proof key; the kit sends no proofs.");
  const exchanges = proxy.exchanges().slice(start);
  const sent = exchanges.filter(isLifecycleRequest);
  const trace = traceFromRecording({ exchanges, origin, credentials, approvals, proofWindowMs: 0 });
  if (trace.decisions.length !== sent.length)
    throw unusable("A lifecycle request in the recording has no recorded answer or names a credential the kit did not hold.");
  return trace;
}

/** `wireTrace` for the lifecycle fixture: one run of the scenario per fixture, read from the proxy's recording. */
export function wireTraceFor(
  process: { readonly baseUrl: string; readonly proxy: RecordingProxy },
  fixture: LifecycleFixture
): () => Promise<LifecycleWireTrace | null> {
  let trace: Promise<LifecycleWireTrace> | undefined;
  return () => (trace ??= driveAndRecord(process, fixture));
}
