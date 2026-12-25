import type { DeclarationSnapshot } from "../pdpp/types.js";
import type { StreamDeclaration } from "../storage/pdpp-records/stream-declaration.js";

/**
 * Project a retained declaration onto the per-stream shapes the RS enforces.
 *
 * `cursorField` is the declared field, or absent: owner stream metadata must
 * report the real current `cursor_field` (spec-core §8; RS item 14). It
 * never drives a store order or a cursor.
 */
export function toStreamDeclarations(
  snapshot: DeclarationSnapshot,
): StreamDeclaration[] {
  return snapshot.streams.map((stream) => ({
    name: stream.name,
    // From the declaration, defaulting to `mutable_state` when a declaration
    // omits it so documents written before the field existed keep their exact
    // meaning. Previously hardcoded, which silently coerced an `append_only`
    // stream into upsert behavior and left a producer's claim unfalsifiable.
    semantics: stream.semantics ?? ("mutable_state" as const),
    primaryKey: stream.primary_key,
    ...(stream.cursor_field !== undefined && {
      cursorField: stream.cursor_field,
    }),
    consentTimeField: stream.consent_time_field,
    requiredFields: stream.required_fields,
    // The declared member list, carried rather than dropped: it is what makes
    // a v0.2 grant's approved projection checkable against the snapshot the
    // grant was resolved from. Without it the RS would have to treat any
    // granted field as servable and answer from whatever a record happened to
    // carry.
    declaredFields: stream.fields,
    // §8 stream metadata reports both; carried from the retained declaration
    // rather than reconstructed, so what a client is told matches what the
    // owner consented against.
    ...(stream.schema && { schema: stream.schema }),
    ...(stream.selection && { selection: stream.selection }),
    ...(stream.query && { query: stream.query }),
    ...(stream.relationships && { relationships: stream.relationships }),
    views: viewsForStream(stream, snapshot.views ?? []),
  }));
}

function viewsForStream(
  stream: DeclarationSnapshot["streams"][number],
  legacy: NonNullable<DeclarationSnapshot["views"]>,
): NonNullable<StreamDeclaration["views"]> {
  // Core stream-local views keep their complete identity, label and fields.
  // A stale or malformed retained shape must not become a usable partial view.
  const declared = stream.views ?? [];
  const localIds = new Set(declared.map((view) => view.id ?? view.name));
  const local = declared
    .filter(
      (view) =>
        view.fields.length > 0 &&
        view.fields.every((field) => stream.fields.includes(field)),
    )
    .map((view) => ({
      id: view.id ?? view.name,
      fields: view.fields,
      ...(view.label !== undefined && { label: view.label }),
    }));
  const sourceWide = legacy
    .filter((view) => !localIds.has(view.id ?? view.name))
    .map((view) => ({
      id: view.id ?? view.name,
      fields: view.fields.filter((field) => stream.fields.includes(field)),
      ...(view.label !== undefined && { label: view.label }),
    }))
    .filter((view) => view.fields.length > 0);
  return [...local, ...sourceWide];
}
