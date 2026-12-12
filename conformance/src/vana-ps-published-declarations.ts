// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

type Json = Record<string, unknown>;

/**
 * Every declaration document the kit published and the product acknowledged, by source and version: the operator's
 * own copy. The product serves no declaration back (POST /pdpp/declarations has no read), so this is the only source
 * of a published revision's display text; the suite labels it operator input, never a product answer.
 *
 * It is also the one record of which revision is current for a source on a server. More than one kit module publishes
 * the same source (the selection controls, the page render hooks), so a module that kept its own "current" would miss
 * the others' publishes: a render restore left the product stamping grants with a revision the authorization family
 * did not report. Every publisher records here, and every reader asks here.
 */
const published = new Map<string, Json>();
const key = (source: unknown, version: unknown) => `${String(source)}\n${String(version)}`;

/** Per server and source: the versions the product holds, and the one it made current last. */
const lives = new Map<string, { readonly held: Set<string>; current?: string }>();
const life = (baseUrl: string, source: string) => {
  const id = key(baseUrl, source);
  let found = lives.get(id);
  if (found === undefined) {
    found = { held: new Set() };
    lives.set(id, found);
  }
  return found;
};

const identity = (document: Json): { source: string; version: string } | undefined => {
  const source = (document.source as { id?: unknown } | undefined)?.id;
  const version = document.declaration_version;
  return typeof source === "string" && typeof version === "string" ? { source, version } : undefined;
};

/**
 * Record a document the product answered 200 with its own version. The route makes a version current only the first
 * time it accepts it: a version it already holds answers 200 and leaves the current one current
 * (packages/server/src/pdpp/declaration-registry.ts), so only a new version moves this server's current revision.
 */
export function rememberPublished(baseUrl: string, document: Json): void {
  const named = identity(document);
  if (named === undefined) {
    return;
  }
  published.set(key(named.source, named.version), structuredClone(document));
  const server = life(baseUrl, named.source);
  if (!server.held.has(named.version)) {
    server.held.add(named.version);
    server.current = named.version;
  }
}

/**
 * Record a version the server holds from boot configuration. It is held, so a later submission of the same version does
 * not move the current revision, and it does not itself become current over a revision published since.
 */
export function rememberBoot(baseUrl: string, document: Json): void {
  const named = identity(document);
  if (named !== undefined) {
    life(baseUrl, named.source).held.add(named.version);
  }
}

/** The version the kit last made current for this source on this server; undefined while the boot one is. */
export function currentRevision(baseUrl: string, source: string): string | undefined {
  return lives.get(key(baseUrl, source))?.current;
}

/** The document published for this source and version, or undefined. */
export function publishedDeclaration(source: string, version: string): Json | undefined {
  const document = published.get(key(source, version));
  return document === undefined ? undefined : structuredClone(document);
}
