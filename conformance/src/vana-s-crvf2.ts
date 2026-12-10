// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The owner-list sort fixture (`operatorHttpFixture.ownerListSort`) for the disposable Vana server.
//
// The case asks whether an owner list follows the CURRENT declaration's cursor field while a client list follows the
// sort field its grant froze from the declaration it was issued under. The fixture makes that history through the
// product's own routes, in the order Core describes, on a separate server (never the measured one):
//
//   1. publish a declaration whose cursor field is `prior_at` (operator route; the disposable wrapper restarts after it);
//   2. open two connections of the source and ingest six witness records through the producer route;
//   3. issue a client grant over both connections (authorize, review, approve, token);
//   4. publish a declaration whose cursor field is `current_at` (restart);
//   5. read the stream as the owner in both directions and as the client in ascending order.
//
// Nothing here answers for the product: each fact the suite checks (the frozen sort field, the declaration versions,
// the handles) is the product's own answer, and a refused step leaves the member out so the case stays Not run.

import type { OperatorHttpFixture } from "@pdpp/conformance-suite";
import {
  captureList,
  ingestRows,
  issueGrant,
  openConnection,
  VANA_BLOBHTTP_SOURCE_ID,
  VANA_FIELD_REFUSAL_STREAM,
  type VanaBlobHttpConfig,
} from "./vana-ps-blobhttp.ts";
import { mintOwnerToken } from "./vana-ps-owner.ts";

type Fetch = typeof fetch;
type Json = Record<string, unknown>;
type OwnerListSort = NonNullable<OperatorHttpFixture["ownerListSort"]>;

const SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema";

/** The six witness records the case expects (suite src/harness/operator-http.ts OWNER_LIST_SORT_WITNESSES). */
/** Name the step that stopped the history, so a run log shows where the product refused. */
const miss = (step: number): undefined => {
  console.error(`[owner-list-sort] history stopped at step ${step}`);
  return undefined;
};

const WITNESSES = {
  a: { instance: 1, prior_at: "2026-01-05", current_at: "2026-02-02" },
  b: { instance: 0, prior_at: "2026-01-01", current_at: "2026-02-02" },
  c: { instance: 0, prior_at: "2026-01-04", current_at: "2026-02-02" },
  d: { instance: 1, prior_at: "2026-01-06", current_at: "2026-02-01" },
  e: { instance: 0, prior_at: "2026-01-03", current_at: null },
  f: { instance: 1, prior_at: "2026-01-02" },
} as const;

/** The field-refusal source's declaration with `prior_at` and `current_at` date fields and `cursorField` as its cursor. */
export function sortDeclaration(version: string, cursorField: "prior_at" | "current_at"): Json {
  return {
    protocol_version: "0.1.0",
    source: { kind: "connector", id: VANA_BLOBHTTP_SOURCE_ID },
    declaration_version: version,
    publisher: { id: "https://pdpp.dev/conformance-suite" },
    display: { name: "Conformance owner-list sort fixture" },
    streams: [
      {
        name: VANA_FIELD_REFUSAL_STREAM,
        description: "Six witness records with two date fields, one of which is the cursor field.",
        display: { label: VANA_FIELD_REFUSAL_STREAM },
        semantics: "mutable_state",
        schema: {
          $schema: SCHEMA_DIALECT,
          type: "object",
          properties: {
            id: { type: "string" },
            prior_at: { type: "string", format: "date" },
            current_at: { type: ["string", "null"], format: "date" },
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

/** Compare by code point, the order the case checks the owner handles in. */
const byCodePoint = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

export function vanaOwnerListSortFixture(config: VanaBlobHttpConfig, http: Fetch = fetch) {
  const base = config.baseUrl.replace(/\/$/u, "");
  const source = VANA_BLOBHTTP_SOURCE_ID;
  const stream = VANA_FIELD_REFUSAL_STREAM;
  const publish = async (version: string, cursorField: "prior_at" | "current_at"): Promise<boolean> => {
    if (!config.operatorToken) {
      return false;
    }
    const response = await http(`${base}/pdpp/declarations`, {
      method: "POST",
      headers: { authorization: `Bearer ${config.operatorToken}`, "content-type": "application/json" },
      body: JSON.stringify(sortDeclaration(version, cursorField)),
    });
    return response.status === 200;
  };
  return async (): Promise<OwnerListSort | undefined> => {
    const run = crypto.randomUUID();
    const prior = `sort-prior-${run}`;
    const current = `sort-current-${run}`;
    if (!(await publish(prior, "prior_at"))) {
      return miss(1);
    }
    const first = await openConnection(config, source, "Owner-list sort fixture A", http);
    const second = await openConnection(config, source, "Owner-list sort fixture B", http);
    if (!(first && second)) {
      return miss(2);
    }
    // Instance 0 is the connection with the lower handle, the order the case expects the pair in.
    const [low, high] = [first, second].sort((a, b) => byCodePoint(a.id, b.id));
    if (!(low && high)) {
      return miss(3);
    }
    const connections = [low, high] as const;
    for (const [index, connection] of connections.entries()) {
      const rows = Object.entries(WITNESSES)
        .filter(([, seed]) => seed.instance === index)
        .map(([id, seed]) => ({
          id,
          data: { id, prior_at: seed.prior_at, ...("current_at" in seed ? { current_at: seed.current_at } : {}) },
        }));
      // biome-ignore lint/performance/noAwaitInLoops: one connection's ingest at a time keeps the write order stable
      if (!(await ingestRows(config, connection, source, stream, rows, http))) {
        return miss(4);
      }
    }
    const granted = await issueGrant(
      config,
      low.sourceOwner,
      { fields: ["id", "prior_at", "current_at"], instanceIds: [low.id, high.id], source, stream },
      http
    );
    const clientHandles = connections.map(({ id }) => granted?.handleOf.get(id));
    const [clientLow, clientHigh] = clientHandles;
    if (!(granted && clientLow && clientHigh)) {
      return miss(5);
    }
    if (!(await publish(current, "current_at"))) {
      return miss(6);
    }
    const owner = await mintOwnerToken(base, config.ownerBootstrapToken, source, http);
    if (!owner) {
      return miss(7);
    }
    const query = (order: "asc" | "desc") => ({ limit: String(Object.keys(WITNESSES).length), order });
    const ownerAsc = await captureList(base, stream, owner, "", query("asc"));
    const ownerDesc = await captureList(base, stream, owner, "", query("desc"));
    const clientAsc = await captureList(base, stream, granted.accessToken, granted.grantId, query("asc"));
    if (!(ownerAsc && ownerDesc && clientAsc)) {
      return miss(8);
    }
    // An owner read names no grant; the record scope a client read carries stays on the client capture only.
    const ownerRead = ({ clientRecordScope: _scope, ...read }: typeof ownerAsc) => ({ ...read, stream });
    return {
      client: { grant: granted.rawGrant, asc: { ...clientAsc, stream } },
      currentDeclaration: { sourceId: source, version: current, stream, cursorField: "current_at", primaryKey: ["id"] },
      instances: [
        { owner: low.id, client: clientLow },
        { owner: high.id, client: clientHigh },
      ],
      owner: {
        scope: { sourceId: source, stream, instanceIds: [low.id, high.id] },
        asc: ownerRead(ownerAsc),
        desc: ownerRead(ownerDesc),
      },
      priorDeclaration: { sourceId: source, version: prior, stream, cursorField: "prior_at" },
      seededRecords: WITNESSES,
    };
  };
}

/** Add `ownerListSort` to the HTTP fixture; the history is made once, on first use. Disposable server only. */
export function withOwnerListSort(
  httpFixture: () => Promise<OperatorHttpFixture | null>,
  config: VanaBlobHttpConfig,
  http: Fetch = fetch
): () => Promise<OperatorHttpFixture | null> {
  const build = vanaOwnerListSortFixture(config, http);
  let made: Promise<OwnerListSort | undefined> | undefined;
  return async () => {
    const fixture = await httpFixture();
    if (!fixture) {
      return fixture;
    }
    made ??= build().catch(() => undefined);
    const ownerListSort = await made;
    return ownerListSort ? { ...fixture, ownerListSort } : fixture;
  };
}
