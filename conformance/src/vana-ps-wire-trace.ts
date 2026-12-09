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
import { claimsDigest } from "@pdpp/conformance-suite";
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
 * `invalid_grant` entry is the product declining, and is not an accepted request.
 */
function decodedAnswer(exchange: RecordedExchange, askedFor: readonly string[]): boolean {
  const body = jsonObject(exchange.responseBody);
  if (exchange.status === 200) {
    const [only, ...rest] = Array.isArray(body.grants) ? (body.grants as unknown[]) : [];
    const entry = typeof only === "object" && only !== null ? (only as Record<string, unknown>) : undefined;
    return rest.length === 0 && entry !== undefined && entry.error === undefined && askedFor.includes(String(entry.grant_id));
  }
  return typeof body.error === "string";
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
    clientType: "public",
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
    // The one client is public and sends no proof, so no proof window is configured.
    proofWindowMs: 0,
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

/** When the token endpoint's answer that carried `token` was complete. */
function issuedAtOf(proxy: RecordingProxy, token: string): number | undefined {
  return proxy
    .exchanges()
    .find(
      (exchange) =>
        new URL(exchange.path, "http://proxy.invalid").pathname === TOKEN_PATH &&
        exchange.status === 200 &&
        text(exchange.responseBody).includes(token)
    )?.respondedAt;
}

async function present(origin: string, fields: readonly (readonly [string, string])[]): Promise<void> {
  const reply = await fetch(new URL(LIFECYCLE_PATH, origin), {
    method: "POST",
    headers: { "content-type": FORM_TYPE },
    body: new URLSearchParams(fields.map(([name, value]) => [name, value])).toString(),
  });
  await reply.arrayBuffer();
}

const OWNER_LABEL = "owner";

/**
 * Drive the clock boot's own routes as the client and owner would, then read the recording. Two grants are issued: A is
 * disabled before its token is ever presented, then recovered; B stays live and carries the malformed requests.
 * Returns null when the server cannot issue them or has no disable route, so the case reports no records.
 */
async function driveAndRecord(
  process: { readonly baseUrl: string; readonly proxy: RecordingProxy },
  fixture: LifecycleFixture
): Promise<LifecycleWireTrace | null> {
  const { baseUrl: origin, proxy } = process;
  const [lost, live] = [await fixture.issue({}), await fixture.issue({})];
  if (!(lost && live && fixture.disableToken)) return null;
  const at = (token: string) => issuedAtOf(proxy, token) ?? Number.NaN;
  const credentials: KnownCredential[] = [
    { token: live.accessToken, kind: "access", clientId: live.clientId, grantIds: [live.grantId], issuedAt: at(live.accessToken) },
  ];
  const grantB = live.grantId;
  const tokenB = live.accessToken;

  // The accepted request, and each isolated defect: a repeated grant_id, no grant_id, an unknown hint, and both writes.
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
    ["reported_at", new Date(0).toISOString()],
  ]);

  // The owner disables A's tokens before A's token is ever presented; the client then presents it.
  const mark = proxy.exchanges().length;
  await fixture.disableToken(lost.accessToken);
  const disabledAt = answeredAt(proxy, mark, DISABLE_PATH);
  if (disabledAt === undefined) return null;
  credentials.push({
    token: lost.accessToken,
    kind: "access",
    clientId: lost.clientId,
    grantIds: [lost.grantId],
    issuedAt: at(lost.accessToken),
    disabledAt,
  });
  await present(origin, [["token", lost.accessToken], ["grant_id", lost.grantId]]);

  // Recovery as the owner approves it, then the recovered credential's own lifecycle request.
  const approvals: RecordingFacts["approvals"][number][] = [];
  const before = (await fixture.recoveryProbe?.inventory?.(OWNER_LABEL, lost.clientId)) ?? [];
  const recovered = await fixture.recover?.(lost.clientId, [lost.grantId]);
  const body = recovered?.body;
  const answer = typeof body === "object" && body !== null ? (body as Record<string, unknown>) : {};
  if (recovered?.status === 200 && typeof answer.access_token === "string") {
    const token = answer.access_token;
    const after = (await fixture.recoveryProbe?.inventory?.(OWNER_LABEL, lost.clientId)) ?? [];
    const readStatus = await fixture.read?.(token, lost.clientId);
    credentials.push({ token, kind: "recovery", clientId: lost.clientId, grantIds: [lost.grantId], issuedAt: at(token) });
    approvals.push({
      approvalId: `recovery-${sha256(token).slice(0, 12)}`,
      approvedGrantIds: [lost.grantId],
      clientId: lost.clientId,
      dataGrantIdsCreated: after.filter((id) => !before.includes(id)),
      issuedAt: at(token),
      readAuthority: readStatus === 200,
      recoveryToken: token,
      refreshTokenIssued: typeof answer.refresh_token === "string",
    });
    await present(origin, [["token", token], ["grant_id", lost.grantId]]);
  }

  if (credentials.some((credential) => !Number.isFinite(credential.issuedAt))) return null;
  return traceFromRecording({ exchanges: proxy.exchanges(), origin, credentials, approvals });
}

/** `wireTrace` for the lifecycle fixture: one run of the scenario per fixture, read from the proxy's recording. */
export function wireTraceFor(
  process: { readonly baseUrl: string; readonly proxy: RecordingProxy },
  fixture: LifecycleFixture
): () => Promise<LifecycleWireTrace | null> {
  let trace: Promise<LifecycleWireTrace | null> | undefined;
  return () => (trace ??= driveAndRecord(process, fixture));
}
