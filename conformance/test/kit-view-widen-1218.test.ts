// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// View evolution (AS-13): the kit's `view-widen` fault publishes a new revision of the declaration that defines the view,
// through the product's own operator route, and prints the widened fields. It must name a field the stream's schema
// declares (a refusal for an invalid field would pass the case for the wrong reason), and the view on the real notes
// declaration must be the one that changes.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
// @ts-expect-error a plain module of the kit
import { widened } from "../v3/hooks/life/view-widen.mjs";

const notes = JSON.parse(readFileSync(new URL("../v3/server-declarations/conformance-notes.json", import.meta.url), "utf8"));

test("the view gains the field, a new revision is named, and the other views and streams are untouched", () => {
  const made = widened(notes, { stream: "notes", view: "title", addField: "body" });
  assert.deepEqual(made.fields, ["title", "body"]);
  assert.notEqual(made.document.declaration_version, notes.declaration_version);
  assert.deepEqual(made.document.views.find((view: { name: string }) => view.name === "titles").fields, ["id", "title"]);
  assert.deepEqual(made.document.streams, notes.streams);
});

test("a field the stream does not declare is refused, a view the declaration does not define is not this declaration's, and a field already in the view is not added twice", () => {
  assert.match(widened(notes, { stream: "notes", view: "title", addField: "nope" }).refused, /declares no field/);
  assert.equal(widened(notes, { stream: "notes", view: "missing", addField: "body" }), undefined);
  assert.deepEqual(widened(notes, { stream: "notes", view: "titles", addField: "title" }).fields, ["id", "title"]);
});

test("the launcher routes `view-widen` to the hook", () => {
  const launch = readFileSync(new URL("../v3/launch", import.meta.url), "utf8");
  assert.match(launch, /view-widen\)[\s\S]*hooks\/life\/view-widen\.mjs/);
});
