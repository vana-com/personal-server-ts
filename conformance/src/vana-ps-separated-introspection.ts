// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// `separatedIntrospectionFixture` (lane conf-s6-build-b4, trimmed by conf-s7-topology): captures of the Personal
// Server's own introspection answers, taken through the co-located route POST /pdpp/v1/introspect.
//
// Vana is co-located only, so it has no separated resource server and the program ruled that duties of a separated
// resource server are Not applicable to it (src/vana-ps-inapplicable-topology.ts). This file serves the duties that
// Core imposes whatever the deployment shape is: what the authorization server's introspection answer carries
// (instance bindings, required_fields, exp, pairwise scope) and what a client read discloses. Each capture is one real
// exchange: the issuance journey (authorize, review, approve, PKCE exchange), the introspection of the token it
// returned, and an ordinary client records read under that token. Nothing is rewritten, stood in for or answered by
// this file.
//
// Known cost, a suite-side matter: the suite reads the mere presence of this member as proof that separation is
// observable (requirements/applicability.ts topologyDecision), so a separated-only case that cites a Core condition
// runs instead of reading Not applicable. None of those cases can decide here, because the fixture supplies no fault
// or later capture they need; the records whose own condition is the separation are declared Not applicable instead.
//
// What is supplied: `client`, `repeatedClient`, `otherClient` and `otherSource` (the four issuances), `tokenExpiry`,
// and `frozenRead` with its control read, an internal subject and two already-observed client results.
//
// What is left absent, so the cases that need it stay Not run:
//   - `owner`: the owner token's introspection answer carries `source_id` and `instance_ids` of one source and no
//     `pdpp_instance_bindings` (packages/core/src/pdpp/tokens.ts:447-455, 505-516), and a token is scoped to one source,
//     so the two-source owner context the case describes cannot be had.
//   - `timeRead`: the seed streams' consent-time field is a non-null date-time and no declared stream carries a
//     date-time field that admits a null; the launcher's declarations would have to change.
//   - `frozenRead.faults`, `afterDeclarationChange`, `currentRequiredFields`, `absentStorage`: each needs the AS answer
//     rewritten or the declaration changed under the grant, which no ordinary endpoint does.

import type { SeparatedIntrospectionFixture } from "@pdpp/conformance-suite";
import { vanaOperatorDeclaration, VANA_OPERATOR_STREAMS } from "./vana-ps-operator.ts";
import { connectorOf, mintOwnerToken, writeQuery } from "./vana-ps-owner.ts";
import { vanaSeedDeclaration, VANA_SEED_SOURCE_ID, VANA_SEED_STREAM } from "./vana-ps-seed-fixtures.ts";

type Fetch = typeof fetch;
type Json = Record<string, unknown>;
// The suite's entry point exports the fixture only; its parts are read off it.
type FrozenReadEvidence = NonNullable<SeparatedIntrospectionFixture["frozenRead"]>;
type IntrospectedIssuance = NonNullable<SeparatedIntrospectionFixture["client"]>;
type IntrospectedRead = FrozenReadEvidence["control"];
type IntrospectionExchange = IntrospectedIssuance["introspection"];

const DATA_ACCESS_TYPE = "https://pdpp.dev/data-access";
const PKCE_VERIFIER = "pdpp-conformance-verifier-0000000000000000000000000000";
const CORE_VERSION = "0.1";
const PUBLIC_LINK_HEADERS = new Set(["content-location", "link", "location"]);

export interface VanaSeparatedIntrospectionConfig {
  readonly baseUrl: string;
  readonly clientId: string;
  readonly otherClientId?: string;
  readonly ownerBootstrapToken: string;
  readonly purposeCode: string;
  readonly redirectUri: string;
}

const object = (value: unknown): Json =>
  typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : {};
const strings = (value: unknown): string[] => (Array.isArray(value) ? value.filter((v) => typeof v === "string") : []);

async function s256(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return Buffer.from(digest).toString("base64url");
}

/** A source of the kit with one declared stream, its seeded rows' fields and the declaration it was published with. */
interface Source {
  readonly fields: readonly string[];
  readonly id: string;
  readonly revision: string;
  readonly requiredFields: readonly string[];
  readonly stream: string;
}

/** The facts of a source are read from the declaration module that wrote it, never from the product's answers. */
function sourceOf(declaration: Json, stream: string, fields: readonly string[]): Source {
  const source = object(declaration.source);
  const declared = (Array.isArray(declaration.streams) ? declaration.streams : []).map(object).find(({ name }) => name === stream);
  return {
    fields,
    id: String(source.id),
    revision: String(declaration.declaration_version),
    requiredFields: strings(object(declared?.schema).required),
    stream,
  };
}

const SEED = sourceOf(vanaSeedDeclaration(), VANA_SEED_STREAM, ["id", "label", "note"]);
const OPERATOR = sourceOf(vanaOperatorDeclaration(), VANA_OPERATOR_STREAMS.mutable_state, ["id", "label"]);

interface Instance {
  readonly id: string;
  readonly owner: string;
}

interface Issued {
  readonly accessToken: string;
  readonly issuance: IntrospectedIssuance;
}

export function vanaSeparatedIntrospection(
  config: VanaSeparatedIntrospectionConfig,
  http: Fetch = fetch
): () => Promise<SeparatedIntrospectionFixture | null> {
  const base = config.baseUrl.replace(/\/$/u, "");

  /** One real request, kept as the suite's exchange: status, parsed body and the request's method, URL and header names. */
  const exchange = async (
    method: string,
    path: string,
    headers: Record<string, string>,
    body?: string
  ): Promise<IntrospectionExchange & { readonly headers: Headers }> => {
    const url = `${base}${path}`;
    // A redirect is never followed: the answer recorded is the product's answer from this route, or none.
    const response = await http(url, { method, headers, redirect: "manual", ...(body === undefined ? {} : { body }) });
    if (response.url && response.url !== url) {
      throw new Error(`response came from ${response.url}, not the requested route`);
    }
    const text = await response.text();
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = undefined;
    }
    return {
      body: parsed,
      headers: response.headers,
      request: { method, url, headerNames: Object.keys(headers) },
      status: response.status,
    };
  };

  /** A fresh connection of the source and the owner token for it. Null when the product refuses either. */
  const openInstance = async (source: Source, label: string): Promise<Instance | null> => {
    const owner = await mintOwnerToken(base, config.ownerBootstrapToken, source.id, http);
    if (!owner) {
      return null;
    }
    const id = `conn_${crypto.randomUUID()}`;
    const registered = await http(`${base}/pdpp/connections/${id}`, {
      method: "PUT",
      headers: { authorization: `Bearer ${owner}`, "content-type": "application/json" },
      body: JSON.stringify({ source_id: source.id, method_id: connectorOf(source.id), label }),
    });
    return registered.ok ? { id, owner } : null;
  };

  /** Ingest rows through the ordinary producer route; true only when the product took every one. */
  const ingest = async (source: Source, instance: Instance, rows: readonly Json[]): Promise<boolean> => {
    const response = await http(
      `${base}/v1/streams/${encodeURIComponent(source.stream)}/records/ingest?${writeQuery(source.id)}`,
      {
        method: "POST",
        headers: { authorization: `Bearer ${instance.owner}`, "content-type": "application/json" },
        body: JSON.stringify(
          rows.map((data) => ({ instance: instance.id, key: data.id, emitted_at: new Date().toISOString(), data }))
        ),
      }
    );
    const body = object(await response.json().catch(() => undefined));
    const taken = (typeof body.accepted === "number" ? body.accepted : 0) + (typeof body.unchanged === "number" ? body.unchanged : 0);
    return response.ok && Array.isArray(body.rejected) && body.rejected.length === 0 && taken === rows.length;
  };

  /** The server's own introspection of a token, asked with the owner's token for the source. */
  const introspect = (owner: string, token: string) =>
    exchange(
      "POST",
      "/pdpp/v1/introspect",
      { authorization: `Bearer ${owner}`, "content-type": "application/x-www-form-urlencoded" },
      new URLSearchParams({ token }).toString()
    );

  /**
   * One approved client grant over one connection through the real journey, the introspection of its token, and the
   * Unix expiry that the token response and its HTTP Date place in one wall-clock second (else no expiry is claimed).
   */
  const issue = async (
    source: Source,
    instance: Instance,
    clientId: string,
    internalSubject: string
  ): Promise<(Issued & { readonly expiry?: number }) | null> => {
    const ownerHeaders = { authorization: `Bearer ${instance.owner}`, "content-type": "application/json" };
    const submitted = await exchange(
      "POST",
      "/pdpp/v1/authorize",
      ownerHeaders,
      JSON.stringify({
        client_id: clientId,
        redirect_uri: config.redirectUri,
        code_challenge: await s256(PKCE_VERIFIER),
        code_challenge_method: "S256",
        client_display: { name: "pdpp-conformance-suite" },
        authorization_details: [
          {
            type: DATA_ACCESS_TYPE,
            source: { id: source.id },
            purpose_code: config.purposeCode,
            access_mode: "continuous",
            streams: [{ name: source.stream, fields: [...source.fields], instance_ids: [instance.id] }],
          },
        ],
      })
    );
    const session = object(submitted.body).session_id;
    if (submitted.status !== 201 || typeof session !== "string") {
      return null;
    }
    const reviewed = await exchange("GET", `/pdpp/v1/authorize/${encodeURIComponent(session)}/review`, {
      authorization: `Bearer ${instance.owner}`,
    });
    const artifact = object(object(reviewed.body).review);
    if (reviewed.status !== 200 || Object.keys(artifact).length === 0) {
      return null;
    }
    const approved = await exchange(
      "POST",
      `/pdpp/v1/authorize/${encodeURIComponent(session)}/approve`,
      ownerHeaders,
      JSON.stringify(typeof artifact.review_digest === "string" ? { review_digest: artifact.review_digest } : {})
    );
    const approval = object(approved.body);
    const code = typeof approval.redirect_uri === "string" ? new URL(approval.redirect_uri).searchParams.get("code") : null;
    if (approved.status !== 200 || !code || typeof approval.grant_id !== "string") {
      return null;
    }
    const before = Date.now();
    const token = await exchange(
      "POST",
      "/pdpp/v1/token",
      { "content-type": "application/x-www-form-urlencoded" },
      new URLSearchParams({
        grant_type: "authorization_code",
        code,
        client_id: clientId,
        redirect_uri: config.redirectUri,
        code_verifier: PKCE_VERIFIER,
      }).toString()
    );
    const after = Date.now();
    const tokenBody = object(token.body);
    if (token.status !== 200 || typeof tokenBody.access_token !== "string") {
      return null;
    }
    const introspection = await introspect(instance.owner, tokenBody.access_token);
    // The expected handle is not read from the token result it will be compared with. Handles are assigned by the
    // product at approval (random, so unknowable before issuance); the introspection's own binding of a handle to the
    // stored connection this kit registered (`rs_instance` equals `instance.id`) and to the grant the owner approved
    // (`grant_id` from the approve answer) is the observation that ties one handle to that known connection. Without
    // that binding there is no independent reference and the issuance is left out (the cases stay Not run).
    const context = object(introspection.body);
    const bound = (Array.isArray(context.pdpp_instance_bindings) ? context.pdpp_instance_bindings : [])
      .map(object)
      .filter(
        (binding) =>
          binding.source_id === source.id && binding.stream === source.stream && binding.rs_instance === instance.id
      )
      .map(({ instance_id }) => instance_id);
    const handle = typeof bound[0] === "string" && bound.every((id) => id === bound[0]) ? bound[0] : undefined;
    if (
      !handle ||
      introspection.status !== 200 ||
      context.active !== true ||
      context.grant_id !== approval.grant_id ||
      context.client_id !== clientId
    ) {
      return null;
    }
    const { headers: _tokenHeaders, ...tokenResult } = token;
    const { headers: _introspectionHeaders, ...introspected } = introspection;
    // The expiry is the whole second the exchange fell in (local clock before and after, and the response's Date
    // header all agree) plus the response's own expires_in, so it is recorded without consulting the introspection.
    const second = Math.floor(before / 1000);
    const dated = Date.parse(token.headers.get("date") ?? "") / 1000;
    const expiresIn = tokenBody.expires_in;
    const expiry =
      Math.floor(after / 1000) === second && dated === second && typeof expiresIn === "number" && Number.isInteger(expiresIn)
        ? second + expiresIn
        : undefined;
    return {
      accessToken: tokenBody.access_token,
      ...(expiry === undefined ? {} : { expiry }),
      issuance: {
        approved: {
          clientId,
          internalSubject,
          revision: source.revision,
          sourceId: source.id,
          streams: [
            {
              name: source.stream,
              requiredFields: [...source.requiredFields],
              instances: [{ handle, stored: instance.id }],
            },
          ],
        },
        introspection: introspected,
        tokenResult,
      },
    };
  };

  /** The internal subject, as the server's introspection of the owner's own token names it. */
  const ownerSubject = async (instance: Instance): Promise<string | null> => {
    const answer = await introspect(instance.owner, instance.owner);
    const subject = object(answer.body).subject_id;
    return answer.status === 200 && typeof subject === "string" && subject ? subject : null;
  };

  const build = async (): Promise<SeparatedIntrospectionFixture | null> => {
    const instance = await openInstance(SEED, "Separated introspection fixture");
    const rows: Json[] = [
      { id: "sep-1", label: "Separated one", note: "separated-note-one" },
      { id: "sep-2", label: "Separated two", note: "separated-note-two" },
    ];
    if (!(instance && (await ingest(SEED, instance, rows)))) {
      return null;
    }
    const internalSubject = await ownerSubject(instance);
    if (!internalSubject) {
      return null;
    }
    // Retry only to land the token exchange inside one wall-clock second; a grant that misses it still serves
    // every capture except the expiry, which is then left unclaimed.
    let client: Awaited<ReturnType<typeof issue>> = null;
    for (let attempt = 0; attempt < 3; attempt += 1) {
      // biome-ignore lint/performance/noAwaitInLoops: each attempt is one whole issuance
      const candidate = await issue(SEED, instance, config.clientId, internalSubject);
      client ??= candidate;
      if (candidate?.expiry !== undefined) {
        client = candidate;
        break;
      }
    }
    if (!client) {
      return null;
    }

    const handle = client.issuance.approved.streams[0]?.instances[0]?.handle;
    const bearer = { authorization: `Bearer ${client.accessToken}`, "pdpp-version": CORE_VERSION };
    const listPath = `/v1/streams/${encodeURIComponent(SEED.stream)}/records`;
    const list = await exchange("GET", listPath, bearer);
    const controlIntrospection = await introspect(instance.owner, client.accessToken);
    const first = rows[0] as Json;
    const detail = handle
      ? await exchange(
          "GET",
          `${listPath}/${encodeURIComponent(String(first.id))}?${new URLSearchParams({ instance_id: handle })}`,
          bearer
        )
      : undefined;
    const firstPage = await exchange("GET", `${listPath}?limit=1`, bearer);
    const next = object(firstPage.body).next_cursor;
    const continuation =
      typeof next === "string" && next
        ? await exchange("GET", `${listPath}?${new URLSearchParams({ limit: "1", cursor: next })}`, bearer)
        : undefined;

    const publicHeaders = (headers: Headers): [string, string][] =>
      [...headers.entries()].filter(([name]) => PUBLIC_LINK_HEADERS.has(name.toLowerCase()));
    const observed = (
      surface: "record detail" | "page continuation",
      result: (IntrospectionExchange & { readonly headers: Headers }) | undefined
    ) => {
      if (!result) {
        return [];
      }
      const { headers, ...rest } = result;
      return [{ surface, result: { ...rest, headers: publicHeaders(headers) } }] as const;
    };
    const { headers: _listHeaders, ...listResult } = list;
    const { headers: _controlHeaders, ...controlContext } = controlIntrospection;
    const control: IntrospectedRead = {
      contract: CORE_VERSION,
      introspection: controlContext,
      result: listResult,
      selection: { stream: SEED.stream },
    };
    const frozenRead: FrozenReadEvidence | undefined = handle
      ? {
          clientResults: [...observed("record detail", detail), ...observed("page continuation", continuation)],
          control,
          internalSubject,
          // What the fixture ingested for the record, never read back from the product.
          record: { data: first, id: String(first.id), instance: handle },
        }
      : undefined;

    // A second grant of the same client over the same connection (distinct grant id, same pairwise scope), the same
    // connection under a second registered client (another pairwise sector), and a connection of another source.
    const repeated = await issue(SEED, instance, config.clientId, internalSubject);
    const other = config.otherClientId ? await issue(SEED, instance, config.otherClientId, internalSubject) : null;
    const operator = await openInstance(OPERATOR, "Separated introspection other source");
    const otherSourceReady =
      operator !== null && (await ingest(OPERATOR, operator, [{ id: "sep-op-1", label: "Other source record" }]));
    const otherSource = otherSourceReady && operator ? await issue(OPERATOR, operator, config.clientId, internalSubject) : null;

    return {
      client: client.issuance,
      ...(frozenRead ? { frozenRead } : {}),
      ...(other ? { otherClient: other.issuance } : {}),
      ...(otherSource ? { otherSource: otherSource.issuance } : {}),
      ...(repeated ? { repeatedClient: repeated.issuance } : {}),
      ...(client.expiry === undefined ? {} : { tokenExpiry: client.expiry }),
    };
  };

  // One run captures once: the grants and reads are made on first use and shared by every case.
  let captured: Promise<SeparatedIntrospectionFixture | null> | undefined;
  return () => {
    captured ??= build().catch(() => null);
    return captured;
  };
}
