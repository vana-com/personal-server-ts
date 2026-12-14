// SPDX-License-Identifier: Apache-2.0

import { createHash } from "node:crypto";

const MAX_WITNESSES = 16;
const MAX_URL_BYTES = 16 * 1024;
const MAX_PARAMETERS = 64;
const REDIRECTS: ReadonlySet<number> = new Set([301, 302, 303, 307, 308]);
const digest = (value: string) => createHash("sha256").update(value, "utf8").digest("hex");
const isDigest = (value: string) => value.length === 64 && /^[a-f0-9]{64}$/u.test(value);
const bounded = (value: string) => Buffer.byteLength(value, "utf8") <= MAX_URL_BYTES;

interface EntryBinding {
  readonly requestSha256: string;
  readonly responseSha256: string;
  readonly locationSha256: string;
  readonly status: number;
}

export interface ObservedEntryRedirect extends EntryBinding {
  readonly requestUrl: string;
  readonly location: string;
}

/** Produced only by an independent observer of a GET that already happened, never from the first response's Location. */
export interface ObservedEntryContinuation {
  readonly provenance: "independently-observed-signed-out-next-get";
  readonly entry: EntryBinding;
  readonly request: Request;
}

interface ApprovedContinuationRoute {
  readonly accountOrigin: string;
  readonly path: string;
}

function exactRoute(route: ApprovedContinuationRoute): URL | null {
  if (!bounded(route.accountOrigin) || !bounded(route.path)) return null;
  const account = URL.parse(route.accountOrigin);
  if (!account || route.accountOrigin !== account.origin ||
      (account.protocol !== "https:" && (account.protocol !== "http:" || !["127.0.0.1", "[::1]"].includes(account.hostname)))) return null;
  const destination = URL.parse(route.path, account);
  if (!destination || destination.origin !== account.origin || route.path !== destination.pathname ||
      destination.pathname === "/pdpp/authorize") return null;
  return destination;
}

/**
 * Join an existing redirect to a separately observed ordinary request. This function performs no I/O and
 * never creates a Request from a Location. It is not wired to the kit's live recorder: no independently
 * approved producer supplies this evidence on the current Account fixture.
 */
export function observedEntryContinuation(
  entry: ObservedEntryRedirect,
  route: ApprovedContinuationRoute,
  witnesses: readonly ObservedEntryContinuation[] | null
): { readonly mode: "next-hop"; readonly parametersSha256: string } | null {
  if (!witnesses || witnesses.length > MAX_WITNESSES || !REDIRECTS.has(entry.status) ||
      !isDigest(entry.responseSha256) || !bounded(entry.requestUrl) || !bounded(entry.location)) return null;
  const approved = exactRoute(route);
  const original = URL.parse(entry.requestUrl);
  if (!approved || !original || original.href !== entry.requestUrl || !original.search ||
      original.href !== approved.origin + "/pdpp/authorize" + original.search ||
      entry.requestSha256 !== digest(entry.requestUrl) || entry.locationSha256 !== digest(entry.location)) return null;

  const location = URL.parse(entry.location, original);
  if (!location || location.href !== approved.href + location.search) return null;
  const candidates = witnesses.filter((row) => row.provenance === "independently-observed-signed-out-next-get" &&
    row.entry.requestSha256 === entry.requestSha256);
  const seen = candidates[0];
  if (candidates.length !== 1 || !seen || seen.entry.status !== entry.status ||
      seen.entry.responseSha256 !== entry.responseSha256 || seen.entry.locationSha256 !== entry.locationSha256) return null;
  const next = seen.request;
  if (next.method !== "GET" || next.redirect !== "manual" || next.credentials !== "omit" || next.body !== null ||
      next.headers.keys().next().done !== true || !bounded(next.url) || next.url !== location.href) return null;

  // Use the request the independent observer returned, not values copied from discovery, the first request or Location.
  const observed = URL.parse(next.url);
  if (!observed || !observed.search || observed.searchParams.size > MAX_PARAMETERS) return null;
  const parameters = new URLSearchParams(observed.searchParams);
  parameters.sort();
  return { mode: "next-hop", parametersSha256: digest(parameters.toString()) };
}
