// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { CaseStop, DECLARATION_SELECTION_FIXTURE as SEEDS, SELECTION_FIXTURE as FIXTURE } from "@pdpp/conformance-suite";
import { vanaDeclarationBindings } from "../src/vana-ps-declare.ts";
import {
  VANA_SELECTION_EMPTY_FLOOR,
  VANA_SELECTION_FIELDS_ONLY,
  VANA_SELECTION_INSTANT_MEANING,
  VANA_SELECTION_NULLABLE_TIME,
  vanaSelectionDeclaration,
  vanaSelectionScopes,
} from "../src/vana-ps-selection.ts";

interface DeclaredStream {
  readonly name: string;
  readonly primary_key: readonly string[];
  readonly schema: {
    readonly properties: Readonly<Record<string, { readonly type?: unknown; readonly format?: unknown }>>;
    readonly required: readonly string[];
  };
  readonly selection: { readonly fields: boolean; readonly resources: boolean };
  readonly consent_time_field?: string;
  readonly consent_time_content_may_exceed?: unknown;
  readonly display?: {
    readonly label?: string;
    readonly fields?: Readonly<Record<string, { readonly meaning?: string }>>;
  };
}

const streams = (vanaSelectionDeclaration() as { streams: DeclaredStream[] }).streams;

function declared(name: string): DeclaredStream {
  const stream = streams.find((entry) => entry.name === name);
  assert.ok(stream, `the selection declaration declares ${name}`);
  return stream;
}

test("every declared stream meets the rules the server checks when it accepts a declaration", () => {
  // The server's own checks (packages/core/src/pdpp/declaration.ts): a non-empty primary key of declared fields, required
  // fields among the declared fields, a consent-time field among them, display fields that name declared fields, and a
  // boolean content flag.
  for (const stream of streams) {
    const properties = Object.keys(stream.schema.properties);
    assert.ok(stream.primary_key.length > 0, `${stream.name} declares a primary key`);
    for (const key of stream.primary_key) {
      assert.ok(properties.includes(key), `${stream.name} keys on ${key}, which it declares`);
    }
    for (const field of stream.schema.required) {
      assert.ok(properties.includes(field), `${stream.name} requires ${field}, which it declares`);
    }
    if (stream.consent_time_field !== undefined) {
      assert.ok(properties.includes(stream.consent_time_field), `${stream.name} consent field is declared`);
    }
    for (const field of Object.keys(stream.display?.fields ?? {})) {
      assert.ok(properties.includes(field), `${stream.name} displays ${field}, which it declares`);
    }
    if (stream.consent_time_content_may_exceed !== undefined) {
      assert.equal(typeof stream.consent_time_content_may_exceed, "boolean", `${stream.name} content flag`);
    }
  }
});

test("the empty-floor stream requires no field, and the fields-only stream supports no resources", () => {
  const floor = declared(VANA_SELECTION_EMPTY_FLOOR);
  assert.deepEqual(floor.schema.required, []);
  assert.ok(floor.schema.properties[FIXTURE.minimum], "the empty-floor stream has a field a client can select");
  assert.deepEqual(declared(VANA_SELECTION_FIELDS_ONLY).selection, { fields: true, resources: false });
});

test("the nullable consent-time field is declared with a schema that admits null", () => {
  const { stream, field } = VANA_SELECTION_NULLABLE_TIME;
  const nullable = declared(stream);
  assert.equal(nullable.consent_time_field, field);
  assert.deepEqual(nullable.schema.properties[field], { type: ["string", "null"], format: "date" });
});

test("the statement and instant streams declare what their time field means, and the statement may hold content beyond its bounds", () => {
  const statement = declared(SEEDS.period.stream);
  assert.equal(statement.display?.fields?.[SEEDS.period.field]?.meaning, SEEDS.period.meaning);
  assert.equal(statement.consent_time_content_may_exceed, true);
  assert.equal(
    declared(FIXTURE.dateTime).display?.fields?.[FIXTURE.instantField]?.meaning,
    VANA_SELECTION_INSTANT_MEANING
  );
});

test("the main stream declares no meaning for its date field, so the owner review attributes the date to the source", () => {
  assert.equal(declared(FIXTURE.stream).display?.fields, undefined);
});

test("each new stream gets its own scope row, as every declared stream does", () => {
  const scopes = vanaSelectionScopes();
  for (const name of [VANA_SELECTION_EMPTY_FLOOR, VANA_SELECTION_FIELDS_ONLY, VANA_SELECTION_NULLABLE_TIME.stream]) {
    assert.ok(scopes.includes(`selection.${name}`), `selection.${name} has a scope row`);
  }
});

const SYNTHETIC_OWNER_BEARER = "inert-owner-bearer";
const INERT_BASE_URL = "https://vana-declaration.invalid";
type StreamMetadata = Record<string, unknown>;

/** The ordinary owner stream-metadata shape over the exact fixture the launcher writes. */
function ownerMetadata(name: string): StreamMetadata {
  return { object: "stream_metadata", ...declared(name) };
}

function bindings(
  respond: (name: string) => Response = (name) => Response.json(ownerMetadata(name)),
  boot?: {
    readonly readBootDeclaration: () => unknown;
    readonly observedRevision?: () => string | undefined;
    readonly holdsBootContent?: () => boolean;
  },
) {
  const calls: { readonly name: string; readonly method: string }[] = [];
  const offered = vanaDeclarationBindings({
    baseUrl: INERT_BASE_URL,
    ...boot,
    ownerBearer: async (source) => {
      assert.equal(source, FIXTURE.source, "never read a product or foreign source");
      return SYNTHETIC_OWNER_BEARER;
    },
    http: async (input, init) => {
      const url = new URL(String(input));
      const request = new Request(url, init);
      assert.equal(url.origin, INERT_BASE_URL);
      assert.equal(request.method, "GET", "declaration controls only read owner metadata");
      assert.equal(request.headers.get("authorization"), `Bearer ${SYNTHETIC_OWNER_BEARER}`);
      assert.equal(request.redirect, "error");
      assert.match(url.pathname, /^\/v1\/streams\//u);
      const name = decodeURIComponent(url.pathname.slice("/v1/streams/".length));
      calls.push({ name, method: request.method });
      return respond(name);
    },
  });
  return { ...offered, calls };
}

test("declaration controls report only the independently read boot-stream shapes", async () => {
  const { controls, calls } = bindings();
  assert.deepEqual(calls, [], "binding is inert until a case asks for evidence");
  assert.deepEqual(await controls.declareEmptyRequiredFloor(), {
    stream: VANA_SELECTION_EMPTY_FLOOR,
    field: FIXTURE.minimum,
  });
  assert.deepEqual(await controls.declareFieldsOnlySelection(), {
    stream: VANA_SELECTION_FIELDS_ONLY,
    field: FIXTURE.minimum,
  });
  assert.deepEqual(await controls.declareNullableConsentTime(), {
    ...VANA_SELECTION_NULLABLE_TIME,
    schema: { type: ["string", "null"], format: "date" },
  });
  assert.deepEqual(calls, [
    { name: VANA_SELECTION_EMPTY_FLOOR, method: "GET" },
    { name: VANA_SELECTION_FIELDS_ONLY, method: "GET" },
    { name: VANA_SELECTION_NULLABLE_TIME.stream, method: "GET" },
  ]);
});

test("missing, refused, and inconsistent metadata do not impersonate provisioned declaration shapes", async () => {
  const unavailable = bindings((name) => {
    if (name === VANA_SELECTION_EMPTY_FLOOR) {
      const empty = declared(name);
      return Response.json({ ...ownerMetadata(name), schema: { properties: empty.schema.properties } });
    }
    if (name === VANA_SELECTION_FIELDS_ONLY) {
      return Response.json({ ...ownerMetadata(name), name: FIXTURE.stream });
    }
    return Response.json({ ...ownerMetadata(name), consent_time_field: FIXTURE.minimum });
  });
  const isMissingControl = (control: string) => (error: unknown) =>
    error instanceof CaseStop && error.outcome.outcome === "not-run" &&
    error.outcome.reason.code === `control:controls.${control}`;
  await assert.rejects(unavailable.controls.declareEmptyRequiredFloor(), isMissingControl("declareEmptyRequiredFloor"));
  await assert.rejects(unavailable.controls.declareFieldsOnlySelection(), isMissingControl("declareFieldsOnlySelection"));
  assert.equal(await unavailable.controls.declareNullableConsentTime(), null);

  const refused = bindings(() => new Response(null, { status: 404 }));
  await assert.rejects(refused.controls.declareEmptyRequiredFloor(), isMissingControl("declareEmptyRequiredFloor"));
  assert.deepEqual(await refused.selectionFacts(), {});
});

test("statement, instant and compound facts are derived from the owner readback after synthetic seeding", async () => {
  const reader = bindings();
  const facts = await reader.selectionFacts();
  assert.deepEqual(facts.statementDeclaration, { ...SEEDS.period, format: "date", contentMayExceed: true });
  assert.equal(facts.instantTimeMeaning, VANA_SELECTION_INSTANT_MEANING);
  assert.deepEqual(facts.compoundResource, SEEDS.compound);
  assert.equal(Object.hasOwn(facts, "budgetDateMeaning"), false, "an omitted display field map proves no absence");
  await reader.selectionFacts();
  // The four streams above and the two temporal streams the sort-field case reads back.
  assert.equal(reader.calls.length, 6, "the same boot snapshot is not fetched for every case");
});

test("the exact boot version supplies absent date wording and the flat label; the owner reply can contradict it", async () => {
  const reader = bindings((name) => {
    const metadata = ownerMetadata(name);
    if (name === FIXTURE.stream || name === FIXTURE.dateTime) {
      const { display: _omitted, ...projected } = metadata;
      return Response.json(projected);
    }
    if (name === SEEDS.period.stream) {
      return Response.json({ ...metadata, consent_time_content_may_exceed: false });
    }
    return Response.json(metadata);
  }, { readBootDeclaration: vanaSelectionDeclaration, observedRevision: () => FIXTURE.revision });
  const facts = await reader.selectionFacts();
  assert.equal(facts.budgetDateMeaning, null);
  assert.equal(facts.instantTimeMeaning, VANA_SELECTION_INSTANT_MEANING);
  assert.deepEqual(facts.untaggedLabel, { member: "display.name", text: "Conformance selection fixture" });
  assert.equal(Object.hasOwn(facts, "statementDeclaration"), false);
});

test("unconfirmed revision, foreign source or a tagged label do not supply untagged evidence", async () => {
  let unconfirmedReads = 0;
  const mismatch = bindings(undefined, {
    readBootDeclaration: () => {
      unconfirmedReads++;
      return vanaSelectionDeclaration();
    },
    observedRevision: () => "a-different-version",
  });
  const wrongSource = bindings(undefined, {
    readBootDeclaration: () => ({ ...vanaSelectionDeclaration(), source: { kind: "connector", id: "https://foreign.invalid" } }),
    observedRevision: () => FIXTURE.revision,
  });
  for (const reader of [mismatch, wrongSource]) {
    const facts = await reader.selectionFacts();
    assert.equal(Object.hasOwn(facts, "budgetDateMeaning"), false);
    assert.equal(Object.hasOwn(facts, "untaggedLabel"), false);
  }
  assert.equal(unconfirmedReads, 0, "an unconfirmed fixture version cannot read the boot snapshot");
  const tagged = await bindings(undefined, {
    readBootDeclaration: () => ({ ...vanaSelectionDeclaration(), display: { name: "Flat name", default_language: "en" } }),
    observedRevision: () => FIXTURE.revision,
  }).selectionFacts();
  assert.equal(Object.hasOwn(tagged, "untaggedLabel"), false);
});

test("a positively observed statement stream can use the exact boot meaning and wider-content flag", async () => {
  const reader = bindings((name) => {
    const metadata = ownerMetadata(name);
    if (name === SEEDS.period.stream) {
      const { display: _display, consent_time_content_may_exceed: _flag, ...projected } = metadata;
      return Response.json(projected);
    }
    return Response.json(metadata);
  }, { readBootDeclaration: vanaSelectionDeclaration, observedRevision: () => FIXTURE.revision });
  assert.deepEqual((await reader.selectionFacts()).statementDeclaration, {
    ...SEEDS.period,
    format: "date",
    contentMayExceed: true,
  });

  const untranslated = bindings(undefined, {
    readBootDeclaration: () => {
      const declaration = vanaSelectionDeclaration();
      const streamList = (declaration as { streams: Record<string, unknown>[] }).streams;
      return { ...declaration, streams: streamList.map((stream) =>
        stream.name !== FIXTURE.stream ? stream : { ...stream, display: { label: { en: "Mapped label" } } }) };
    },
    observedRevision: () => FIXTURE.revision,
  });
  assert.equal(Object.hasOwn(await untranslated.selectionFacts(), "untaggedLabel"), false);
});

test("with no review to name the revision (Account entry), boot content the product acknowledged supplies the boot-only facts", async () => {
  const projected = (name: string) => {
    const { display: _display, consent_time_content_may_exceed: _flag, ...rest } = ownerMetadata(name);
    return Response.json(name === SEEDS.period.stream ? rest : ownerMetadata(name));
  };
  const held = await bindings(projected, {
    readBootDeclaration: vanaSelectionDeclaration,
    observedRevision: () => undefined,
    holdsBootContent: () => true,
  }).selectionFacts();
  assert.deepEqual(held.statementDeclaration, { ...SEEDS.period, format: "date", contentMayExceed: true });
  assert.deepEqual(held.untaggedLabel, { member: "display.name", text: "Conformance selection fixture" });

  for (const holds of [false, undefined]) {
    const unheld = await bindings(projected, {
      readBootDeclaration: vanaSelectionDeclaration,
      observedRevision: () => undefined,
      ...(holds === undefined ? {} : { holdsBootContent: () => holds }),
    }).selectionFacts();
    assert.equal(Object.hasOwn(unheld, "statementDeclaration"), false);
    assert.equal(Object.hasOwn(unheld, "untaggedLabel"), false);
  }
});
