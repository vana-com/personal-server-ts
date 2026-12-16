// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { vanaSelectionDeclarationHooks } from "../src/vana-ps-selection-declarations.ts";
import test from "node:test";
import { changeFixtureDisplayValue, observedDisplayValues, withPlainSourceName } from "../src/vana-ps-declaration-display-change.ts";

const source = "fixture:declaration";
const stream = "events";
const fixture = {
  source: { id: source, kind: "connector" },
  declaration_version: "fixture-v1",
  display: { name: "Library" },
  streams: [
    {
      name: stream,
      description: "Things that happened",
      display: { label: "Events", detail: "All entries", meaning: "What happened", fields: { happened: { meaning: "Date of the event" } } },
      views: [{ id: "summary", label: "Summary", fields: ["happened"] }],
      schema: { properties: { happened: { type: "string" }, topic: { type: "string" } } },
    },
    { name: "other", display: { label: "Other" }, schema: { properties: {} } },
    { name: "third", description: "Third things", display: { label: "Third" }, schema: { properties: { note: { type: "string" } } } },
  ],
  selection_presets: [{ id: "basic", label: "Basic" }],
};

test("changes only one stream label or field label without mutating the declaration input", () => {
  const before = structuredClone(fixture);
  const streamChange = changeFixtureDisplayValue(fixture, source, stream, { kind: "stream-label", text: "Activity" });
  const expected = { ...fixture, streams: fixture.streams.map((row) => row.name === stream
    ? { ...row, display: { ...row.display, label: "Activity" } } : row) };
  assert.deepEqual(streamChange, expected);
  const fieldBaseline = changeFixtureDisplayValue(fixture, source, stream, { kind: "field-label", field: "happened", text: "Occurred" });
  assert.ok(fieldBaseline);
  const fieldVariant = changeFixtureDisplayValue(fieldBaseline, source, stream, { kind: "field-label", field: "happened", text: "Happened" });
  assert.deepEqual(fieldVariant, { ...fixture, streams: fixture.streams.map((row) => row.name === stream
    ? { ...row, display: { ...row.display, fields: { happened: { meaning: "Date of the event", label: "Happened" } } } } : row) });
  assert.deepEqual(fixture, before);
});

test("does not publish an implied field, ambiguous stream, foreign source, or unchanged label", () => {
  const change = { kind: "stream-label", text: "Activity" } as const;
  assert.equal(changeFixtureDisplayValue(fixture, "foreign", stream, change), undefined);
  assert.equal(changeFixtureDisplayValue(fixture, source, "missing", change), undefined);
  assert.equal(changeFixtureDisplayValue({ ...fixture, streams: [fixture.streams[0], fixture.streams[0]] }, source, stream, change), undefined);
  assert.equal(changeFixtureDisplayValue(fixture, source, stream, { kind: "field-label", field: "not_declared", text: "Missing" }), undefined);
  assert.equal(changeFixtureDisplayValue(fixture, source, stream, { kind: "stream-label", text: "Events" }), undefined);
});

test("different wire values and explicit empty lists stay distinguishable from absent or ambiguous tuples", () => {
  assert.deepEqual(observedDisplayValues([{ id: "fixture.label", value: "Different observed value", language: "en" }]),
    [{ member: "fixture.label", text: "Different observed value", language: "en" }]);
  assert.deepEqual(observedDisplayValues([{ id: "fixture.label", value: "No assumed language" }]),
    [{ member: "fixture.label", text: "No assumed language", language: null }]);
  assert.deepEqual(observedDisplayValues([]), []);
  assert.equal(observedDisplayValues(undefined), undefined);
  assert.equal(observedDisplayValues([{ id: "fixture.label", value: "One" }, { id: "fixture.label", value: "Two" }]), undefined);
  assert.equal(observedDisplayValues([{ id: "fixture.label", value: "One", language: 1 }]), undefined);
});

test("the AS-34c publisher is absent without an existing operator capability", () => {
  let calls = 0;
  const http: typeof fetch = async () => {
    calls++;
    throw new Error("the fixture must not send a request");
  };
  const hooks = vanaSelectionDeclarationHooks({ baseUrl: "https://as34c-fixture.invalid", http });
  assert.deepEqual(hooks.displayControls(false), {});
  assert.deepEqual(hooks.displayControls(true), {});
  assert.equal(calls, 0);
});

test("changes only the stream's own description, and refuses one that is absent or unchanged", () => {
  const changed = changeFixtureDisplayValue(fixture, source, stream, { kind: "stream-description", text: "Entries kept" });
  assert.deepEqual(changed, { ...fixture, streams: fixture.streams.map((row) => row.name === stream ? { ...row, description: "Entries kept" } : row) });
  assert.equal(changeFixtureDisplayValue(fixture, source, stream, { kind: "stream-description", text: "Things that happened" }), undefined);
  assert.equal(changeFixtureDisplayValue(fixture, source, "other", { kind: "stream-description", text: "Anything" }), undefined);
});

test("a plain source name replaces a language map and its default language, and nothing else changes", () => {
  const localized = { ...fixture, display: { name: { en: "Library", FR: "Bibliothèque" }, default_language: "FR", other: "kept" } };
  const before = structuredClone(localized);
  assert.deepEqual(withPlainSourceName(localized, "Fixture library"), { ...fixture, display: { name: "Fixture library", other: "kept" } });
  assert.deepEqual(localized, before);
});
test("changes only the stream detail, preset label, view label, and meanings, and refuses missing targets", () => {
  const events = fixture.streams[0];
  assert.ok(events);
  assert.deepEqual(changeFixtureDisplayValue(fixture, source, stream, { kind: "stream-detail", text: "Every entry" }),
    { ...fixture, streams: fixture.streams.map((row) => row.name === stream ? { ...row, display: { ...events.display, detail: "Every entry" } } : row) });
  assert.equal(changeFixtureDisplayValue(fixture, source, stream, { kind: "stream-detail", stream: "other", text: "Anything" }), undefined);
  assert.deepEqual(changeFixtureDisplayValue(fixture, source, stream, { kind: "preset-label", text: "Essentials" }),
    { ...fixture, selection_presets: [{ id: "basic", label: "Essentials" }] });
  assert.deepEqual(changeFixtureDisplayValue(fixture, source, stream, { kind: "preset-label", preset: "basic", text: "Essentials" }),
    { ...fixture, selection_presets: [{ id: "basic", label: "Essentials" }] });
  assert.equal(changeFixtureDisplayValue(fixture, source, stream, { kind: "preset-label", preset: "missing", text: "Nope" }), undefined);
  assert.deepEqual(changeFixtureDisplayValue(fixture, source, stream, { kind: "view-label", text: "Overview" }),
    { ...fixture, streams: fixture.streams.map((row) => row.name === stream ? { ...row, views: [{ id: "summary", label: "Overview", fields: ["happened"] }] } : row) });
  assert.equal(changeFixtureDisplayValue(fixture, source, stream, { kind: "view-label", view: "missing", text: "Nope" }), undefined);
  assert.deepEqual(changeFixtureDisplayValue(fixture, source, stream, { kind: "meaning", field: "happened", text: "When it happened" }),
    { ...fixture, streams: fixture.streams.map((row) => row.name === stream
      ? { ...row, display: { ...events.display, fields: { happened: { meaning: "When it happened" } } } } : row) });
  assert.deepEqual(changeFixtureDisplayValue(fixture, source, stream, { kind: "meaning", text: "Things that took place" }),
    { ...fixture, streams: fixture.streams.map((row) => row.name === stream ? { ...row, display: { ...events.display, meaning: "Things that took place" } } : row) });
  assert.equal(changeFixtureDisplayValue(fixture, source, stream, { kind: "meaning", field: "topic", text: "No meaning yet" }), undefined);
  assert.equal(changeFixtureDisplayValue(fixture, source, stream, { kind: "meaning", stream: "other", text: "No meaning yet" }), undefined);
});

test("the old kinds can name another stream", () => {
  assert.deepEqual(changeFixtureDisplayValue(fixture, source, stream, { kind: "stream-label", stream: "third", text: "Third renamed" }),
    { ...fixture, streams: fixture.streams.map((row) => row.name === "third" ? { ...row, display: { label: "Third renamed" } } : row) });
  assert.deepEqual(changeFixtureDisplayValue(fixture, source, stream, { kind: "stream-description", stream: "third", text: "More third things" }),
    { ...fixture, streams: fixture.streams.map((row) => row.name === "third" ? { ...row, description: "More third things" } : row) });
  assert.deepEqual(changeFixtureDisplayValue(fixture, source, stream, { kind: "field-label", stream: "third", field: "note", text: "Note" }),
    { ...fixture, streams: fixture.streams.map((row) => row.name === "third"
      ? { ...row, display: { label: "Third", fields: { note: { label: "Note" } } } } : row) });
  assert.equal(changeFixtureDisplayValue(fixture, source, stream, { kind: "stream-label", stream: "missing", text: "Nope" }), undefined);
});
