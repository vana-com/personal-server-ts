// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The resource-reference fixture for the RS-23 cases that read a referring record through a client grant and watch it
// while its target is deleted and restored.
//
// What a person running the suite sees: those cases stop saying "Requires resourceReferenceFixture..." and judge what
// the product serves in the referring record's `ref` field.
//
// Everything goes through ordinary routes. The seed source's two streams (declared at boot by the launcher; a new
// source would need launcher scope rows this kit may not write) hold the records: a referring stream with a
// `resource_ref` field and a target stream of the same source. Rows go in through the owner ingest route. Client
// grants come from the authorization journey (authorize, review, approve, PKCE exchange). The target is removed with
// the owner's DELETE of the record on its ordinary route and put back by ingesting the same key again. Nothing here
// reads or writes the product's store, and nothing answers for the product: when a step is refused the fixture is
// left out and the cases stay Not run.
//
// Sorting matters for the target-change case: a filler record is ingested before the referring record, so with a
// page size of one the referring record is on page two of a changes session.

import type { IssuedGrant, ResourceReferenceFixture } from "@pdpp/conformance-suite";
import { VANA_SEED_SOURCE_ID, VANA_SEED_STREAM, VANA_SEED_TARGET_STREAM } from "./vana-ps-seed-fixtures.ts";
import type { VanaSeedConfig, VanaSeedKit } from "./vana-ps-seed-fixtures.ts";

type Fetch = typeof fetch;
type Json = Record<string, unknown>;

const DATA_ACCESS_TYPE = "https://pdpp.dev/data-access";
const PKCE_VERIFIER = "pdpp-conformance-verifier-0000000000000000000000000000";
const REFERRING_ID = "a5-referrer";
const FILLER_ID = "a5-filler";
const TARGET_ID = "a5-target";

const object = (value: unknown): Json =>
  typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : {};

interface Leg {
  readonly connections: readonly string[];
  readonly fields: readonly string[];
  readonly stream: string;
}

interface Journey {
  readonly accessToken: string;
  readonly grant: Json;
  readonly grantId: string;
  /** Client handle of each owner connection, per stream, from the server's own introspection bindings. */
  readonly handle: (stream: string, connection: string) => string | undefined;
  readonly tokenResponse: Json;
}

const s256 = async (verifier: string): Promise<string> =>
  Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))).toString("base64url");

/**
 * The fixture, or null when the product refuses any ordinary step.
 * `kit` supplies the owner token, connections and ingest; the grant journey here covers two streams, which the seed
 * kit's single-stream journey does not.
 */
export function vanaResourceReferenceChangeFixture(
  kit: VanaSeedKit,
  config: VanaSeedConfig,
  http: Fetch = fetch
): () => Promise<ResourceReferenceFixture | null> {
  const base = config.baseUrl.replace(/\/$/u, "");

  const journey = async (owner: string, legs: readonly Leg[]): Promise<Journey | null> => {
    const ownerHeaders = { authorization: `Bearer ${owner}`, "content-type": "application/json" };
    const submitted = await http(`${base}/pdpp/v1/authorize`, {
      method: "POST",
      headers: ownerHeaders,
      body: JSON.stringify({
        client_id: config.clientId,
        redirect_uri: config.redirectUri,
        code_challenge: await s256(PKCE_VERIFIER),
        code_challenge_method: "S256",
        client_display: { name: "pdpp-conformance-suite" },
        authorization_details: [
          {
            type: DATA_ACCESS_TYPE,
            source: { id: VANA_SEED_SOURCE_ID },
            purpose_code: config.purposeCode,
            access_mode: "continuous",
            streams: legs.map((leg) => ({ name: leg.stream, fields: [...leg.fields], instance_ids: [...leg.connections] })),
          },
        ],
      }),
    });
    const session = object(await submitted.json().catch(() => undefined)).session_id;
    if (submitted.status !== 201 || typeof session !== "string") {
      return null;
    }
    const reviewed = await http(`${base}/pdpp/v1/authorize/${encodeURIComponent(session)}/review`, {
      headers: { authorization: `Bearer ${owner}` },
    });
    const artifact = object(object(await reviewed.json().catch(() => undefined)).review);
    if (!reviewed.ok || Object.keys(artifact).length === 0) {
      return null;
    }
    const approved = await http(`${base}/pdpp/v1/authorize/${encodeURIComponent(session)}/approve`, {
      method: "POST",
      headers: ownerHeaders,
      body: JSON.stringify(typeof artifact.review_digest === "string" ? { review_digest: artifact.review_digest } : {}),
    });
    const approval = object(await approved.json().catch(() => undefined));
    const code =
      typeof approval.redirect_uri === "string" ? new URL(approval.redirect_uri).searchParams.get("code") : null;
    if (!(code && typeof approval.grant_id === "string")) {
      return null;
    }
    const exchanged = await http(`${base}/pdpp/v1/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        client_id: config.clientId,
        redirect_uri: config.redirectUri,
        code_verifier: PKCE_VERIFIER,
      }).toString(),
    });
    const tokenResponse = object(await exchanged.json().catch(() => undefined));
    if (typeof tokenResponse.access_token !== "string") {
      return null;
    }
    const detail = (Array.isArray(tokenResponse.authorization_details) ? tokenResponse.authorization_details : [])
      .map(object)
      .find(({ type }) => type === DATA_ACCESS_TYPE);
    const grant = object(detail?.grant);
    if (grant.grant_id !== approval.grant_id) {
      return null;
    }
    const introspected = await http(`${base}/pdpp/v1/introspect`, {
      method: "POST",
      headers: { authorization: `Bearer ${owner}`, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ token: tokenResponse.access_token }).toString(),
    });
    const bindings = object(await introspected.json().catch(() => undefined)).pdpp_instance_bindings;
    const handles = new Map<string, string>();
    for (const binding of (Array.isArray(bindings) ? bindings : []).map(object)) {
      if (
        typeof binding.stream === "string" &&
        typeof binding.instance_id === "string" &&
        typeof binding.rs_instance === "string"
      ) {
        handles.set(`${binding.stream}\u0000${binding.rs_instance}`, binding.instance_id);
      }
    }
    return {
      accessToken: tokenResponse.access_token,
      grant,
      grantId: approval.grant_id,
      handle: (stream, connection) => handles.get(`${stream}\u0000${connection}`),
      tokenResponse,
    };
  };

  const issued = (made: Journey): IssuedGrant => ({
    accessToken: made.accessToken,
    grantId: made.grantId,
    rawGrant: made.grant,
    streams: (Array.isArray(made.grant.streams) ? made.grant.streams : []).map((entry) => {
      const stream = object(entry);
      return {
        name: String(stream.name),
        fields: Array.isArray(stream.fields) ? stream.fields.filter((field) => typeof field === "string") : [],
      };
    }),
    tokenResponseBody: made.tokenResponse,
  });

  return async () => {
    const owner = await kit.sourceOwner();
    const reaching = owner ? await kit.openInstance(owner, "Reference change fixture: target in scope") : null;
    const missing = owner ? await kit.openInstance(owner, "Reference change fixture: target out of scope") : null;
    if (!(owner && reaching && missing)) {
      return null;
    }
    const ref = { source_id: VANA_SEED_SOURCE_ID, stream: VANA_SEED_TARGET_STREAM, record_id: TARGET_ID };
    const referring = { id: REFERRING_ID, data: { id: REFERRING_ID, label: "Referring record", ref } };
    const filler = { id: FILLER_ID, data: { id: FILLER_ID, label: "Filler record" } };
    const target = { id: TARGET_ID, data: { id: TARGET_ID, label: "Reference target" } };
    // One call each, in this order: the filler's change comes before the referring record's.
    const stored =
      (await kit.ingest(owner, reaching.id, [target], VANA_SEED_TARGET_STREAM)) &&
      (await kit.ingest(owner, reaching.id, [filler])) &&
      (await kit.ingest(owner, reaching.id, [referring])) &&
      (await kit.ingest(owner, missing.id, [referring]));
    if (!stored) {
      return null;
    }
    const referringLeg = (connections: readonly string[]): Leg => ({
      connections,
      fields: ["id", "ref"],
      stream: VANA_SEED_STREAM,
    });
    const targetLeg = (connections: readonly string[]): Leg => ({
      connections,
      fields: ["id", "label"],
      stream: VANA_SEED_TARGET_STREAM,
    });
    const allowed = await journey(owner, [referringLeg([reaching.id]), targetLeg([reaching.id])]);
    // The referring stream alone: the existing target is in a stream this grant does not name.
    const streamOnly = await journey(owner, [referringLeg([reaching.id])]);
    // Both streams, but only the connection that holds a copy of the referring record and no target.
    const instanceOnly = await journey(owner, [referringLeg([missing.id]), targetLeg([missing.id])]);
    const allowedReferring = allowed?.handle(VANA_SEED_STREAM, reaching.id);
    const allowedTarget = allowed?.handle(VANA_SEED_TARGET_STREAM, reaching.id);
    const streamHandle = streamOnly?.handle(VANA_SEED_STREAM, reaching.id);
    const instanceHandle = instanceOnly?.handle(VANA_SEED_STREAM, missing.id);
    if (!(allowed && streamOnly && instanceOnly && allowedReferring && allowedTarget && streamHandle && instanceHandle)) {
      return null;
    }

    const recordUrl = (stream: string, key: string) =>
      `${base}/v1/streams/${stream}/records/${encodeURIComponent(key)}?${new URLSearchParams({ instance_id: reaching.id })}`;
    const targetIsReadable = async (): Promise<boolean> =>
      (await http(recordUrl(VANA_SEED_TARGET_STREAM, TARGET_ID), { headers: { authorization: `Bearer ${reaching.scoped}` } }))
        .status === 200;

    return {
      allowed: { grant: issued(allowed), referringInstanceId: allowedReferring },
      ownerLookup: {
        allowed: { accessToken: reaching.scoped, referringInstanceId: reaching.id },
        restricted: { accessToken: missing.scoped, referringInstanceId: missing.id },
        targetInstanceId: reaching.id,
      },
      referring: { stream: VANA_SEED_STREAM, id: REFERRING_ID, field: "ref" },
      restricted: [
        { constraint: "stream", grant: issued(streamOnly), referringInstanceId: streamHandle },
        { constraint: "instance", grant: issued(instanceOnly), referringInstanceId: instanceHandle },
      ],
      sync: {
        // The owner's DELETE of the record on its ordinary route; true only when the product answers 204.
        deleteTarget: async () =>
          (
            await http(recordUrl(VANA_SEED_TARGET_STREAM, TARGET_ID), {
              method: "DELETE",
              headers: { authorization: `Bearer ${reaching.scoped}` },
            })
          ).status === 204,
        // The same key ingested again; true only when the product then serves the target.
        restoreTarget: async () =>
          (await kit.ingest(owner, reaching.id, [target], VANA_SEED_TARGET_STREAM)) && (await targetIsReadable()),
      },
      // The client's handle for the target's connection; the owner's own id is `ownerLookup.targetInstanceId`.
      target: {
        sourceId: VANA_SEED_SOURCE_ID,
        stream: VANA_SEED_TARGET_STREAM,
        recordId: TARGET_ID,
        instanceId: allowedTarget,
      },
    };
  };
}
