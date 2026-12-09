// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// A complete `resourceReferenceFixture` built from one seeded world, so every case that reads it sees the same records
// and grants (RS-2 independent lookup, RS-23 client resolution and the RS-23 owner-scope case; the sync cases stay
// Not run because no `sync` control is supplied). One connection of the seed source holds a referring record and the
// one record it points at, in two streams. Three client grants over that connection are issued through the ordinary
// authorize, review, approve and token journey, one stream-limited and one time-limited besides the target-only one:
//
//   - target-only: the target stream, ending at 2026-04-04T00:00:01Z, which includes the target's instant;
//   - source-only: the referring stream alone (the `stream` leg);
//   - time-limited: the referring stream, and the target stream with the same terms but a window ending at
//     2026-04-04T00:00:00Z, which excludes the target's instant (the `time` leg).
//
// A fourth, unrestricted `allowed` grant covers both streams, and a second connection holds only a copy of the
// referring record for the owner-scope case. Every row goes in through the owner ingest route and every grant comes from the grant journey. Handles are read
// from the server's own introspection bindings, never mapped by position. A step the product refuses leaves the
// whole addition out and the case stays Not run. The suite's own checks decide whether the grants the product
// issued have the shape the case needs.

import type { IssuedGrant, ResourceReferenceFixture } from "@pdpp/conformance-suite";
import { VANA_SEED_SOURCE_ID, VANA_SEED_STREAM, VANA_SEED_TARGET_STREAM } from "./vana-ps-seed-fixtures.ts";
import type { VanaSeedConfig, VanaSeedKit } from "./vana-ps-seed-fixtures.ts";

type Fetch = typeof fetch;
type Json = Record<string, unknown>;

const DATA_ACCESS_TYPE = "https://pdpp.dev/data-access";
const PKCE_VERIFIER = "pdpp-conformance-verifier-0000000000000000000000000000";

const REFERRING_ID = "lookup-referrer-1";
const TARGET_ID = "lookup-target-1";
/** The target's stored instant: the same moment as 2026-04-04T00:00:00Z, written on the preceding date at -05:00. */
const TARGET_INSTANT = "2026-04-03T19:00:00-05:00";
const TARGET_FIELDS = ["id", "event_at"] as const;
const REFERRING_FIELDS = ["id", "ref"] as const;
/** The target stream's consent time field (`consent_time_field` in the seed declaration). */
const TIME_FIELD = "event_at";
const UNTIL_INCLUDING = "2026-04-04T00:00:01Z";
const UNTIL_EXCLUDING = "2026-04-04T00:00:00Z";

const object = (value: unknown): Json =>
  typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : {};
const strings = (value: unknown): string[] => (Array.isArray(value) ? value.filter((v) => typeof v === "string") : []);

async function s256(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return Buffer.from(digest).toString("base64url");
}

interface StreamRequest {
  readonly fields: readonly string[];
  readonly name: string;
  readonly until?: string;
}

interface Granted {
  readonly grant: IssuedGrant;
  /** The client's handle for the connection, per stream of the grant, from the introspection bindings. */
  readonly handleOf: ReadonlyMap<string, string>;
}

/**
 * The terms the product itself returned for the grant, against what was asked: exactly the requested streams, each with
 * exactly the requested fields and one instance handle, no resource list, and a time constraint that is the requested
 * `until` on the stream's consent time field with no `since` or nothing at all when no window was asked. A grant whose
 * returned terms differ is never labelled as a stream-limited or time-limited leg.
 */
function returnedTermsMatch(granted: readonly Json[], requested: readonly StreamRequest[]): boolean {
  if (granted.length !== requested.length || new Set(granted.map(({ name }) => name)).size !== granted.length) {
    return false;
  }
  return requested.every((ask) => {
    const got = granted.find(({ name }) => name === ask.name);
    const fields = strings(got?.fields);
    if (!got || fields.length !== ask.fields.length || !ask.fields.every((field) => fields.includes(field))) {
      return false;
    }
    if (strings(got.instance_ids).length !== 1 || got.resources !== undefined) {
      return false;
    }
    const window = got.time_constraint;
    if (ask.until === undefined) {
      return window === undefined;
    }
    const bound = object(window);
    return bound.type === "date-time" && bound.field === TIME_FIELD && bound.until === ask.until && bound.since === undefined;
  });
}

/** Issue one client grant over the given streams of the seed source, scoped to one connection. Null when refused. */
async function issue(
  config: VanaSeedConfig,
  http: Fetch,
  owner: string,
  connection: string,
  streams: readonly StreamRequest[]
): Promise<Granted | null> {
  const base = config.baseUrl.replace(/\/$/u, "");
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
          streams: streams.map((stream) => ({
            name: stream.name,
            fields: [...stream.fields],
            instance_ids: [connection],
            ...(stream.until ? { time_range: { until: stream.until } } : {}),
          })),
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
  const code = typeof approval.redirect_uri === "string" ? new URL(approval.redirect_uri).searchParams.get("code") : null;
  if (!(approved.ok && code && typeof approval.grant_id === "string")) {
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
  if (exchanged.status !== 200 || typeof tokenResponse.access_token !== "string") {
    return null;
  }
  const detail = (Array.isArray(tokenResponse.authorization_details) ? tokenResponse.authorization_details : [])
    .map(object)
    .find(({ type }) => type === DATA_ACCESS_TYPE);
  const rawGrant = object(detail?.grant);
  const granted = (Array.isArray(rawGrant.streams) ? rawGrant.streams : []).map(object);
  if (rawGrant.grant_id !== approval.grant_id || !returnedTermsMatch(granted, streams)) {
    return null;
  }
  const introspected = await http(`${base}/pdpp/v1/introspect`, {
    method: "POST",
    headers: { authorization: `Bearer ${owner}`, "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ token: tokenResponse.access_token }).toString(),
  });
  const bound = object(await introspected.json().catch(() => undefined)).pdpp_instance_bindings;
  const bindings = (Array.isArray(bound) ? bound : []).map(object);
  const handleOf = new Map<string, string>();
  for (const stream of streams) {
    const listed = strings(granted.find(({ name }) => name === stream.name)?.instance_ids);
    // The handle must be one the grant lists for this stream and one the server binds to this connection.
    const matching = bindings.filter(
      (binding) =>
        binding.stream === stream.name && binding.rs_instance === connection && typeof binding.instance_id === "string"
    );
    const handle = matching.length === 1 ? (matching[0]?.instance_id as string) : undefined;
    if (listed.length !== 1 || handle === undefined || listed[0] !== handle) {
      return null;
    }
    handleOf.set(stream.name, handle);
  }
  return {
    grant: {
      accessToken: tokenResponse.access_token,
      grantId: approval.grant_id,
      rawGrant,
      streams: granted.map((stream) => ({ name: String(stream.name), fields: strings(stream.fields) })),
      tokenResponseBody: tokenResponse,
    },
    handleOf,
  };
}

/** The whole reference fixture, over the isolated pair. */
export type IndependentLookupAddition = ResourceReferenceFixture;

/**
 * Build the isolated pair, the second connection and the four grants. Null when any step is refused or a grant's returned terms differ from the request. The result is made once per run and shared.
 */
export function vanaIndependentLookup(
  kit: VanaSeedKit,
  config: VanaSeedConfig,
  http: Fetch = fetch
): () => Promise<IndependentLookupAddition | null> {
  let made: Promise<IndependentLookupAddition | null> | undefined;
  const make = async (): Promise<IndependentLookupAddition | null> => {
    const owner = await kit.sourceOwner();
    const instance = owner ? await kit.openInstance(owner, "Independent lookup fixture") : null;
    const without = owner ? await kit.openInstance(owner, "Independent lookup fixture: target out of scope") : null;
    if (!(owner && instance && without)) {
      return null;
    }
    const ref = { source_id: VANA_SEED_SOURCE_ID, stream: VANA_SEED_TARGET_STREAM, record_id: TARGET_ID };
    const referringRow = { id: REFERRING_ID, data: { id: REFERRING_ID, label: "Independent lookup referrer", ref } };
    const stored =
      (await kit.ingest(
        owner,
        instance.id,
        [{ id: TARGET_ID, data: { id: TARGET_ID, event_at: TARGET_INSTANT } }],
        VANA_SEED_TARGET_STREAM
      )) &&
      (await kit.ingest(owner, instance.id, [referringRow])) &&
      (await kit.ingest(owner, without.id, [referringRow]));
    if (!stored) {
      return null;
    }
    const target = { name: VANA_SEED_TARGET_STREAM, fields: TARGET_FIELDS };
    const referring = { name: VANA_SEED_STREAM, fields: REFERRING_FIELDS };
    const targetOnly = await issue(config, http, owner, instance.id, [{ ...target, until: UNTIL_INCLUDING }]);
    const sourceOnly = await issue(config, http, owner, instance.id, [referring]);
    const excluded = await issue(config, http, owner, instance.id, [referring, { ...target, until: UNTIL_EXCLUDING }]);
    const allowed = await issue(config, http, owner, instance.id, [referring, target]);
    const handle = (granted: Granted | null, stream: string) => granted?.handleOf.get(stream);
    const targetHandle = handle(targetOnly, VANA_SEED_TARGET_STREAM);
    const sourceHandle = handle(sourceOnly, VANA_SEED_STREAM);
    const excludedHandle = handle(excluded, VANA_SEED_STREAM);
    const allowedHandle = handle(allowed, VANA_SEED_STREAM);
    if (!(targetOnly && sourceOnly && excluded && allowed && targetHandle && sourceHandle && excludedHandle && allowedHandle)) {
      return null;
    }
    // One target, one handle: every grant must name the target by the handle the target-only grant does. A product
    // that mints a handle per grant leaves the fixture out rather than one the cases would judge on mismatched inputs.
    if (handle(excluded, VANA_SEED_TARGET_STREAM) !== targetHandle || handle(allowed, VANA_SEED_TARGET_STREAM) !== targetHandle) {
      return null;
    }
    return {
      allowed: { grant: allowed.grant, referringInstanceId: allowedHandle },
      independentLookup: {
        // What the seed wrote, narrowed to the fields the owner approved for the target stream.
        expectedData: { id: TARGET_ID, event_at: TARGET_INSTANT },
        targetOnly: targetOnly.grant,
      },
      ownerLookup: {
        allowed: { accessToken: instance.scoped, referringInstanceId: instance.id },
        restricted: { accessToken: without.scoped, referringInstanceId: without.id },
        targetInstanceId: instance.id,
      },
      referring: { stream: VANA_SEED_STREAM, id: REFERRING_ID, field: "ref" },
      restricted: [
        { constraint: "stream", grant: sourceOnly.grant, referringInstanceId: sourceHandle },
        { constraint: "time", grant: excluded.grant, referringInstanceId: excludedHandle },
      ],
      target: {
        sourceId: VANA_SEED_SOURCE_ID,
        stream: VANA_SEED_TARGET_STREAM,
        recordId: TARGET_ID,
        instanceId: targetHandle,
      },
    };
  };
  return () => {
    made ??= make().catch(() => null);
    return made;
  };
}

/**
 * The isolated world's reference fixture when it can be made whole, otherwise the base fixture untouched. The two are
 * never mixed: a case reading the result sees records and grants from one world.
 */
export function withIndependentLookup(
  base: () => Promise<ResourceReferenceFixture | null>,
  lookup: () => Promise<IndependentLookupAddition | null>
): () => Promise<ResourceReferenceFixture | null> {
  return async () => (await lookup()) ?? base();
}
