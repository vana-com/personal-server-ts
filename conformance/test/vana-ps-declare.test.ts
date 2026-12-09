// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { DECLARATION_SELECTION_FIXTURE as SEEDS, SELECTION_FIXTURE as FIXTURE } from "@pdpp/conformance-suite";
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
