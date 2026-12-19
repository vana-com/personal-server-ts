// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

type Json = Record<string, unknown>;

export type DeclarationDisplayValueChange =
  | { readonly kind: "stream-label"; readonly stream?: string; readonly text: string }
  | { readonly kind: "field-label"; readonly stream?: string; readonly field: string; readonly text: string }
  | { readonly kind: "stream-description"; readonly stream?: string; readonly text: string }
  | { readonly kind: "stream-detail"; readonly stream?: string; readonly text: string }
  | { readonly kind: "preset-label"; readonly preset?: string; readonly text: string }
  | { readonly kind: "view-label"; readonly stream?: string; readonly view?: string; readonly text: string }
  | { readonly kind: "meaning"; readonly stream?: string; readonly field?: string; readonly text: string };

export interface ObservedDisplayValue {
  readonly member: string;
  readonly text: string;
  readonly language: string | null;
}

const object = (value: unknown): Json | undefined =>
  value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Json) : undefined;

/** Change one input value in the selection fixture, without changing scope, schema, or any other display member. */
export function changeFixtureDisplayValue(
  document: Json,
  sourceId: string,
  streamName: string,
  change: DeclarationDisplayValueChange
): Json | undefined {
  if (object(document.source)?.id !== sourceId || !Array.isArray(document.streams)) return undefined;
  if (typeof change.text !== "string" || !change.text.trim() || change.text.length > 160) return undefined;

  if (change.kind === "preset-label") {
    // Presets live beside the streams: `selection_presets[].label`, keyed by `id` (a legacy `name` is accepted too).
    if (!Array.isArray(document.selection_presets)) return undefined;
    const presets = document.selection_presets.map((row, index) => ({ preset: object(row), index }))
      .filter(({ preset }) => change.preset === undefined || preset?.id === change.preset || preset?.name === change.preset);
    const hit = presets.length === 1 ? presets[0] : undefined;
    if (!hit?.preset || typeof hit.preset.label !== "string" || hit.preset.label === change.text) return undefined;
    return { ...document, selection_presets: document.selection_presets.map((row, index) =>
      index === hit.index ? { ...hit.preset, label: change.text } : row) };
  }

  const matches = document.streams.map((row, index) => ({ stream: object(row), index }))
    .filter(({ stream }) => stream?.name === (change.stream ?? streamName));
  const hit = matches.length === 1 ? matches[0] : undefined;
  const stream = hit?.stream;
  if (!hit || !stream) return undefined;
  const replaceStream = (next: Json): Json => ({ ...document, streams: (document.streams as unknown[]).map((row, index) =>
    index === hit.index ? next : row) });

  if (change.kind === "stream-description") {
    // The description is the stream's own text, beside its display block, not inside it.
    if (typeof stream.description !== "string" || stream.description === change.text) return undefined;
    return replaceStream({ ...stream, description: change.text });
  }
  if (change.kind === "view-label") {
    // Views live on the stream: `streams[].views[].label`, keyed by `id` (a legacy `name` is accepted too).
    if (!Array.isArray(stream.views)) return undefined;
    const views = stream.views.map((row, index) => ({ view: object(row), index }))
      .filter(({ view }) => change.view === undefined || view?.id === change.view || view?.name === change.view);
    const viewHit = views.length === 1 ? views[0] : undefined;
    if (!viewHit?.view || typeof viewHit.view.label !== "string" || viewHit.view.label === change.text) return undefined;
    return replaceStream({ ...stream, views: stream.views.map((row, index) =>
      index === viewHit.index ? { ...viewHit.view, label: change.text } : row) });
  }

  const display = object(stream.display);
  if (!display) return undefined;
  let nextDisplay: Json;
  if (change.kind === "stream-label" || change.kind === "stream-detail" || (change.kind === "meaning" && change.field === undefined)) {
    // One plain member of the stream's display block: its label, its detail, or its meaning.
    const member = change.kind === "stream-label" ? "label" : change.kind === "stream-detail" ? "detail" : "meaning";
    if (typeof display[member] !== "string" || display[member] === change.text) return undefined;
    nextDisplay = { ...display, [member]: change.text };
  } else if (change.kind === "field-label" || change.kind === "meaning") {
    const field = change.field as string;
    const properties = object(object(stream.schema)?.properties);
    if (!properties || !Object.hasOwn(properties, field)) return undefined;
    const fields = display.fields === undefined ? {} : object(display.fields);
    if (!fields) return undefined;
    const previous = Object.hasOwn(fields, field) ? object(fields[field]) : {};
    if (!previous) return undefined;
    if (change.kind === "meaning") {
      // A field's meaning is `display.fields.<field>.meaning`; only field-label may introduce a first value.
      if (typeof previous.meaning !== "string" || previous.meaning === change.text) return undefined;
      nextDisplay = { ...display, fields: { ...fields, [field]: { ...previous, meaning: change.text } } };
    } else {
      if ((previous.label !== undefined && typeof previous.label !== "string") || previous.label === change.text)
        return undefined;
      // A first call can introduce a baseline label for an as-yet unlabeled declared field. A comparison
      // then replaces that label, leaving a pre-existing meaning and all other terms untouched.
      nextDisplay = { ...display, fields: { ...fields, [field]: { ...previous, label: change.text } } };
    }
  } else {
    return undefined;
  }

  return replaceStream({ ...stream, display: nextDisplay });
}

/**
 * The same declaration with the source's name as one plain string and no default language. A one-value comparison must not
 * carry a language tag on the value it changes (a plain string takes `display.default_language`), so the comparison runs on
 * a declaration that names no language. The language versions of the name are measured by the localized vectors.
 */
export function withPlainSourceName(document: Json, name: string): Json {
  const { default_language: _language, name: _name, ...display } = object(document.display) ?? {};
  return { ...document, display: { ...display, name } };
}

/** Read only this response's exact, unambiguous tuples; absent or malformed is not an empty list. */
export function observedDisplayValues(value: unknown): readonly ObservedDisplayValue[] | undefined {
  if (!Array.isArray(value) || value.length > 200) return undefined;
  const observed: ObservedDisplayValue[] = [], members = new Set<string>();
  for (const item of value) {
    const row = object(item);
    const id = row?.id;
    const text = row?.value;
    const language = row?.language;
    if (typeof id !== "string" || !id || id.length > 256 || members.has(id) || typeof text !== "string" || text.length > 2048 ||
      (language !== undefined && language !== null && (typeof language !== "string" || !language || language.length > 64)))
      return undefined;
    members.add(id);
    observed.push({ member: id, text, language: language ?? null });
  }
  return observed;
}
