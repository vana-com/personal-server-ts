// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// `operatorHttpFixture.ownerListSort` (lane conf-a3-http): six synthetic records across two instances of a source of
// its own, a client grant issued before the stream's cursor field changes, the change itself through the operator's
// declaration route, and then the three ordinary list captures the case reads (owner ascending, owner descending,
// client ascending). Nothing here sorts, answers or judges: every order the case checks comes from the product's own
// list responses.
//
// The product has no compatibility check on a re-published declaration (server/src/pdpp/declaration-registry.ts
// `accept`: a new version label is stored and becomes current), and an owner list follows the current declared
// cursor field (core/src/api/pdpp-records-list.ts:567). A step the product refuses leaves the member out.

import type { OperatorHttpFixture } from "@pdpp/conformance-suite";
import {
  captureList,
  ingestRows,
  issueGrant,
  issued,
  openConnection,
  s256,
  type VanaBlobHttpConfig,
} from "./vana-ps-blobhttp.ts";
import { listedConnectionIds } from "./vana-ps-owner-inventory.ts";
import { connectorOf, mintOwnerToken } from "./vana-ps-owner.ts";

type Fetch = typeof fetch;
type Json = Record<string, unknown>;
type OwnerListSort = NonNullable<OperatorHttpFixture["ownerListSort"]>;

const SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema";
const DATA_ACCESS_TYPE = "https://pdpp.dev/data-access";
const PKCE_VERIFIER = "pdpp-conformance-verifier-0000000000000000000000000000";

export const VANA_SORT_SOURCE_ID = "https://pdpp-conformance.invalid/source/a3sort";
export const VANA_SORT_CONNECTOR = connectorOf(VANA_SORT_SOURCE_ID);
export const VANA_SORT_STREAM = "owner_sort";
const PRIOR_FIELD = "prior_at";
const CURRENT_FIELD = "current_at";

/**
 * The six records the suite prescribes (packages/conformance-suite harness/operator-http.ts OWNER_LIST_SORT_WITNESSES):
 * `instance` is the index into the two connections ordered by their owner handle; `f` has no `current_at` at all and
 * `e` has it null.
 */
const WITNESSES = {
  a: { instance: 1, prior_at: "2026-01-05", current_at: "2026-02-02" },
  b: { instance: 0, prior_at: "2026-01-01", current_at: "2026-02-02" },
  c: { instance: 0, prior_at: "2026-01-04", current_at: "2026-02-02" },
  d: { instance: 1, prior_at: "2026-01-06", current_at: "2026-02-01" },
  e: { instance: 0, prior_at: "2026-01-03", current_at: null },
  f: { instance: 1, prior_at: "2026-01-02" },
} as const;

function sortDeclaration(version: string, cursorField: string): Json {
  return {
    protocol_version: "0.1.0",
    source: { kind: "connector", id: VANA_SORT_SOURCE_ID },
    declaration_version: version,
    publisher: { id: "https://pdpp.dev/conformance-suite" },
    display: { name: "Conformance owner-list sort fixture" },
    streams: [
      {
        name: VANA_SORT_STREAM,
        description: "Records with two date fields, either of which the stream declares as its cursor field.",
        display: { label: VANA_SORT_STREAM },
        semantics: "mutable_state",
        schema: {
          $schema: SCHEMA_DIALECT,
          type: "object",
          properties: {
            id: { type: "string" },
            [PRIOR_FIELD]: { type: "string", format: "date" },
            [CURRENT_FIELD]: { type: ["string", "null"], format: "date" },
          },
          required: ["id"],
          additionalProperties: false,
        },
        primary_key: ["id"],
        cursor_field: cursorField,
        selection: { fields: true, resources: false },
      },
    ],
    extensions: {},
  };
}

/** The declaration the server boots with: the prior cursor field. The boot script writes it beside the others. */
export function vanaSortDeclaration(): Json {
  return sortDeclaration("a3sort-boot", PRIOR_FIELD);
}

/** The scope rows the server needs to serve the source: one per stream, `<connector>.<stream>`. */
export function vanaSortScopes(): string[] {
  return [`${VANA_SORT_CONNECTOR}.${VANA_SORT_STREAM}`];
}

const object = (value: unknown): Json =>
  typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : {};

interface ServingFacts {
  readonly version: string;
  readonly cursorField: string;
  readonly primaryKey: readonly string[];
}

/**
 * What the server serves for the stream now: the declaration version an owner review names, and the cursor field and
 * primary key the owner stream metadata reports. Null when either answer is missing.
 */
async function servingFacts(
  config: VanaBlobHttpConfig,
  owner: string,
  http: Fetch
): Promise<ServingFacts | null> {
  const base = config.baseUrl.replace(/\/$/u, "");
  const opened = await http(`${base}/pdpp/v1/authorize`, {
    method: "POST",
    headers: { authorization: `Bearer ${owner}`, "content-type": "application/json" },
    body: JSON.stringify({
      client_id: config.clientId,
      redirect_uri: config.redirectUri,
      code_challenge: await s256(PKCE_VERIFIER),
      code_challenge_method: "S256",
      client_display: { name: "pdpp-conformance-suite" },
      authorization_details: [
        {
          type: DATA_ACCESS_TYPE,
          source: { id: VANA_SORT_SOURCE_ID },
          purpose_code: config.purposeCode,
          access_mode: "continuous",
          streams: [{ name: VANA_SORT_STREAM }],
        },
      ],
    }),
  });
  const session = object(await opened.json().catch(() => undefined)).session_id;
  if (opened.status !== 201 || typeof session !== "string") {
    return null;
  }
  const reviewed = await http(`${base}/pdpp/v1/authorize/${encodeURIComponent(session)}/review`, {
    headers: { authorization: `Bearer ${owner}` },
  });
  const version = object(object(object(await reviewed.json().catch(() => undefined)).review).data).source_declaration_version;
  const metadata = await http(`${base}/v1/streams/${VANA_SORT_STREAM}`, {
    headers: { authorization: `Bearer ${owner}` },
  });
  const body = object(await metadata.json().catch(() => undefined));
  const primaryKey = Array.isArray(body.primary_key) ? body.primary_key.filter((key) => typeof key === "string") : [];
  return metadata.ok && typeof version === "string" && typeof body.cursor_field === "string"
    ? { version, cursorField: body.cursor_field, primaryKey }
    : null;
}

type Capture = OwnerListSort["owner"]["asc"];

/** An ordinary owner list read: the client capture helper's exchange without a client grant scope. */
async function captureOwnerList(base: string, owner: string, order: "asc" | "desc"): Promise<Capture | null> {
  const query = { limit: String(Object.keys(WITNESSES).length), order };
  const read = await captureList(base, VANA_SORT_STREAM, owner, "", query);
  if (!read) {
    return null;
  }
  const { clientRecordScope: _clientScope, ...rest } = read;
  return { ...rest, stream: VANA_SORT_STREAM };
}

async function ownerListSortFixture(config: VanaBlobHttpConfig, http: Fetch): Promise<OwnerListSort | undefined> {
  const base = config.baseUrl.replace(/\/$/u, "");
  if (!config.operatorToken) {
    return undefined;
  }
  const opened = await Promise.all([
    openConnection(config, VANA_SORT_SOURCE_ID, "Sort fixture", http),
    openConnection(config, VANA_SORT_SOURCE_ID, "Sort fixture", http),
  ]);
  if (!(opened[0] && opened[1])) {
    return undefined;
  }
  // The case orders the pair by owner handle; the witnesses name an instance by its place in that order.
  const [first, second] = opened[0].id < opened[1].id ? [opened[0], opened[1]] : [opened[1], opened[0]];
  const connections = [first, second] as const;
  for (const [index, connection] of connections.entries()) {
    const rows = Object.entries(WITNESSES)
      .filter(([, seed]) => seed.instance === index)
      .map(([id, { instance: _instance, ...fields }]) => ({ id, data: { id, ...fields } as Json }));
    if (!(await ingestRows(config, connection, VANA_SORT_SOURCE_ID, VANA_SORT_STREAM, rows, http))) {
      return undefined;
    }
  }
  const owner = await mintOwnerToken(base, config.ownerBootstrapToken, VANA_SORT_SOURCE_ID, http);
  if (!owner) {
    return undefined;
  }
  const prior = await servingFacts(config, owner, http);
  // The grant that outlives the change: issued while the prior cursor field is current, over both instances.
  const granted = await issueGrant(
    config,
    first.sourceOwner,
    {
      fields: ["id", PRIOR_FIELD],
      instanceIds: [first.id, second.id],
      source: VANA_SORT_SOURCE_ID,
      stream: VANA_SORT_STREAM,
    },
    http
  );
  const handles = [granted?.handleOf.get(first.id), granted?.handleOf.get(second.id)];
  if (!(prior && granted && handles[0] && handles[1])) {
    return undefined;
  }
  const published = await http(`${base}/pdpp/declarations`, {
    method: "POST",
    headers: { authorization: `Bearer ${config.operatorToken}`, "content-type": "application/json" },
    body: JSON.stringify(sortDeclaration(`a3sort-${crypto.randomUUID()}`, CURRENT_FIELD)),
  });
  if (published.status !== 200) {
    return undefined;
  }
  const current = await servingFacts(config, owner, http);
  const listed = await listedConnectionIds(base, owner, VANA_SORT_SOURCE_ID, http);
  if (!(current && listed && listed.has(first.id) && listed.has(second.id))) {
    return undefined;
  }
  const [ownerAsc, ownerDesc, clientAsc] = await Promise.all([
    captureOwnerList(base, owner, "asc"),
    captureOwnerList(base, owner, "desc"),
    captureList(base, VANA_SORT_STREAM, granted.accessToken, granted.grantId, {
      limit: String(Object.keys(WITNESSES).length),
      order: "asc",
    }),
  ]);
  if (!(ownerAsc && ownerDesc && clientAsc)) {
    return undefined;
  }
  return {
    client: { grant: issued(granted).rawGrant, asc: { ...clientAsc, stream: VANA_SORT_STREAM } },
    currentDeclaration: {
      cursorField: current.cursorField,
      primaryKey: current.primaryKey,
      sourceId: VANA_SORT_SOURCE_ID,
      stream: VANA_SORT_STREAM,
      version: current.version,
    },
    instances: [
      { client: handles[0], owner: first.id },
      { client: handles[1], owner: second.id },
    ],
    owner: {
      asc: ownerAsc,
      desc: ownerDesc,
      scope: { instanceIds: [...listed], sourceId: VANA_SORT_SOURCE_ID, stream: VANA_SORT_STREAM },
    },
    priorDeclaration: {
      cursorField: prior.cursorField,
      sourceId: VANA_SORT_SOURCE_ID,
      stream: VANA_SORT_STREAM,
      version: prior.version,
    },
    seededRecords: WITNESSES,
  };
}

/**
 * Add `ownerListSort` to the HTTP fixture. The seed, the grant, the declaration change and the captures happen once,
 * on first use; a step the product refuses leaves the member out and the case reads Not run.
 */
export function withOwnerListSort(
  httpFixture: () => Promise<OperatorHttpFixture | null>,
  config: VanaBlobHttpConfig,
  http: Fetch = fetch
): () => Promise<OperatorHttpFixture | null> {
  let captured: Promise<OwnerListSort | undefined> | undefined;
  return async () => {
    const fixture = await httpFixture();
    if (!fixture) {
      return fixture;
    }
    captured ??= ownerListSortFixture(config, http).catch(() => undefined);
    const ownerListSort = await captured;
    return ownerListSort ? { ...fixture, ownerListSort } : fixture;
  };
}
