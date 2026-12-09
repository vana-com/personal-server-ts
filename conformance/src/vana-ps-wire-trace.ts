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
//   - Times are the proxy's own clock, one timeline for issuance, disabling, requests and approval.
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
    if (exchange.method !== "POST" || new URL(exchange.path, facts.origin).pathname !== LIFECYCLE_PATH) continue;
    if (exchange.status === undefined || exchange.respondedAt === undefined) continue;
    const { form, token } = formOf(exchange);
    const known = token === undefined ? undefined : byToken.get(token);
    // A request whose credential the kit never held has no independent credential record, so it cannot be judged.
    if (!known) continue;
    const claims: WireClaims = {
      method: "POST",
      operation: form.report !== undefined || form.disposition !== undefined ? "write" : "query",
      url: new URL(LIFECYCLE_PATH, facts.origin).href,
      form,
    };
    const body = jsonObject(exchange.responseBody);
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
      receivedAt: exchange.receivedAt,
      status: exchange.status,
      ...(typeof body.error === "string" && { error: body.error }),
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

/** The proxy's time for the first exchange on `path` recorded at or after `from`, once the product had answered 200. */
function answeredAt(proxy: RecordingProxy, from: number, path: string): number | undefined {
  return proxy
    .exchanges()
    .slice(from)
    .find((exchange) => new URL(exchange.path, "http://proxy.invalid").pathname === path && exchange.status === 200)
    ?.respondedAt;
}

/**
 * The token endpoint's 200 answer that carried `token`, read for what it shows: when it was complete, whether the
 * client authenticated (a client secret, assertion or Authorization header makes it confidential) and whether the
 * credential is proof-bound (a DPoP header or token type). Undefined when the recording holds no such answer.
 */
function issuanceOf(proxy: RecordingProxy, token: string) {
  const exchange = proxy
    .exchanges()
    .find(
      (candidate) =>
        new URL(candidate.path, "http://proxy.invalid").pathname === TOKEN_PATH &&
        candidate.status === 200 &&
        text(candidate.responseBody).includes(token)
    );
  if (exchange?.respondedAt === undefined) return undefined;
  const params = new URLSearchParams(text(exchange.requestBody));
  const authenticated =
    exchange.requestHeaders.authorization !== undefined || params.has("client_secret") || params.has("client_assertion");
  const proofBound =
    exchange.requestHeaders.dpop !== undefined || String(jsonObject(exchange.responseBody).token_type).toLowerCase() === "dpop";
  return {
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
  ): Promise<KnownCredential & { readonly proofBound: boolean }> => {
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
  const disabledAt = answeredAt(proxy, mark, DISABLE_PATH);
  if (disabledAt === undefined) throw unusable("The recording holds no 200 answer from the owner's disable route.");
  const credentials: (KnownCredential & { readonly proofBound: boolean })[] = [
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
  const sent = exchanges.filter(
    (exchange) => exchange.method === "POST" && new URL(exchange.path, origin).pathname === LIFECYCLE_PATH
  );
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
