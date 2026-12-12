// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

type Json = Record<string, unknown>;

/**
 * Every declaration document the kit published and the product acknowledged, by source and version: the operator's
 * own copy. The product serves no declaration back (POST /pdpp/declarations has no read), so this is the only source
 * of a published revision's display text; the suite labels it operator input, never a product answer.
 */
const published = new Map<string, Json>();
const key = (source: unknown, version: unknown) => `${String(source)}\n${String(version)}`;

/** Record a document the product answered 200 with its own version. */
export function rememberPublished(document: Json): void {
  const source = (document.source as { id?: unknown } | undefined)?.id;
  if (typeof source === "string" && typeof document.declaration_version === "string") {
    published.set(key(source, document.declaration_version), structuredClone(document));
  }
}

/** The document published for this source and version, or undefined. */
export function publishedDeclaration(source: string, version: string): Json | undefined {
  const document = published.get(key(source, version));
  return document === undefined ? undefined : structuredClone(document);
}
