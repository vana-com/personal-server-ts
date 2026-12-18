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
    // §8 owner metadata reports current views. The retained snapshot's
    // views are source-level field lists; each applies to a stream through
    // the fields the stream declares, as at issuance (selection.ts).
    ...(stream.query && { query: stream.query }),
    ...(stream.relationships && { relationships: stream.relationships }),
    views: servedViews(snapshot, stream),
  }));
}

/**
 * Owner metadata `views` (spec-core §5: each view has `id`, a localizable
 * `label`, and `fields`). A view the stream declares itself comes first and is
 * served as declared, label included; a source-level view the stream does not
 * already declare follows, narrowed to the fields this stream declares.
 */
function servedViews(
  snapshot: DeclarationSnapshot,
  stream: DeclarationSnapshot["streams"][number],
): NonNullable<StreamDeclaration["views"]> {
  const own = (stream.views ?? []).map((view) => ({
    id: view.id ?? view.name,
    ...(view.label !== undefined && { label: view.label }),
    fields: view.fields,
  }));
  const inherited = (snapshot.views ?? [])
    .map((view) => ({
      id: view.id ?? view.name,
      ...(view.label !== undefined && { label: view.label }),
      fields: view.fields.filter((field) => stream.fields.includes(field)),
    }))
    .filter(
      (view) =>
        view.fields.length > 0 && !own.some((kept) => kept.id === view.id),
    );
  return [...own, ...inherited];
}
