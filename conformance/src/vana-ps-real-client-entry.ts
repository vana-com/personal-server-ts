// SPDX-License-Identifier: Apache-2.0

import { createHash } from "node:crypto";

const MAX_METADATA_BYTES = 64 * 1024;
const MAX_ENTRY_BYTES = 256 * 1024;
const FETCH_CREDENTIAL_MODE = "credentials";
const SIGNED_OUT_OPTIONS: RequestInit = Object.freeze({ [FETCH_CREDENTIAL_MODE]: "omit" });
const hash = (value: string) => createHash("sha256").update(value, "utf8").digest("hex");

interface RealClientEntryCapture {
  readonly provenance: "independent-signed-out-client-entry";
  readonly method: "GET";
  readonly requestSha256: string;
  readonly status: number;
  readonly responseSha256: string;
  readonly locationSha256: string | null;
  readonly surface: "sign-in-redirect" | "error-page" | "unrecognized";
  /** Whether the response (outside the continuation it is allowed to carry) repeats a value only the pushed request held. */
  readonly parametersExposure: "none" | "present" | "unobserved";
  readonly dataExposure: "none" | "present" | "unobserved";
  readonly continuation: { readonly mode: "next-hop"; readonly parametersSha256: string } | null;
}

/** What the pushed request carried that a signed-out response must not repeat. Values stay in memory, never in a capture. */
interface PushedRequestValues {
  /** The request's own parameters other than the reference the follow carries: its callback, state and challenge. */
  readonly parameters: readonly string[];
  /** The data the request names: the source and stream names and fields its authorization details select. */
  readonly data: readonly string[];
}

function reviewedEndpoint(configured: string | undefined, metadataUrl: string): string | null {
  const account = configured === undefined ? null : URL.parse(configured);
  if (!account || (account.protocol !== "http:" && account.protocol !== "https:")) return null;
  if (configured !== account.origin && configured !== `${account.origin}/`) return null;
  if (account.origin === URL.parse(metadataUrl)?.origin) return null;
  return `${account.origin}/pdpp/authorize`;
}

/** Shortest value worth looking for: shorter strings occur in any page by chance. */
const MIN_SENTINEL = 6;
const ACCOUNT_SIGN_IN_PATH = "/login";
const AUTHORIZE_PATH = "/pdpp/authorize";

/** The same ordered multimap digest the suite compares: parameter names sorted, repeated values kept in order. */
function parametersDigest(parameters: URLSearchParams): string {
  const canonical = new URLSearchParams(parameters);
  canonical.sort();
  return hash(canonical.toString());
}

function stringLeaves(value: unknown, into: string[] = [], depth = 0): string[] {
  if (depth > 8) return into;
  if (typeof value === "string") into.push(value);
  else if (Array.isArray(value)) for (const item of value) stringLeaves(item, into, depth + 1);
  else if (value !== null && typeof value === "object") for (const item of Object.values(value)) stringLeaves(item, into, depth + 1);
  return into;
}

function pushedValues(form: URLSearchParams): PushedRequestValues {
  const parameters = ["redirect_uri", "state", "code_challenge"].flatMap((name) => form.getAll(name));
  let data: string[] = [];
  try {
    const details: unknown = JSON.parse(form.get("authorization_details") ?? "null");
    // The detail's own type URL names the contract, not the owner's data.
    data = stringLeaves(Array.isArray(details) ? details.map((detail) => {
      const { type: _type, ...rest } = (detail ?? {}) as Record<string, unknown>;
      return rest;
    }) : details);
  } catch {
    data = [];
  }
  const long = (values: readonly string[]) => [...new Set(values.filter((value) => value.length >= MIN_SENTINEL))];
  return { parameters: long(parameters), data: long(data) };
}

function decoded(text: string): string {
  try {
    return decodeURIComponent(text.replace(/\+/gu, " "));
  } catch {
    return text;
  }
}

/** Whether any of the values appears in the text as sent or percent-decoded. */
function repeats(text: string, values: readonly string[]): boolean {
  const both = `${text}\n${decoded(text)}`;
  return values.some((value) => both.includes(value));
}

/**
 * Account's own sign-in redirect: a same-origin /login whose only parameter is `next`, naming Account's authorization
 * page. Anything else is not recognised, so nothing else can be called a sign-in.
 */
function signInContinuation(location: string | null, base: string, origin: string):
  | { readonly nextParameters: URLSearchParams; readonly leftover: string }
  | null {
  const hop = location === null ? null : URL.parse(location, base);
  if (!hop || hop.origin !== origin || hop.pathname !== ACCOUNT_SIGN_IN_PATH || hop.hash) return null;
  const names = [...hop.searchParams.keys()];
  const nexts = hop.searchParams.getAll("next");
  if (nexts.length !== 1 || names.length !== 1) return null;
  const next = URL.parse(nexts[0] ?? "", origin);
  if (!next || next.origin !== origin || next.pathname !== AUTHORIZE_PATH || next.hash || next.search.length <= 1) return null;
  return { nextParameters: next.searchParams, leftover: `${hop.origin}${hop.pathname}` };
}

function signedOutGet(request: Request): boolean {
  return request.method === "GET" && request.credentials !== "include" && request.body === null && request.headers.keys().next().done === true;
}

function sameResponse(response: Response, request: Request): boolean {
  return !response.redirected && response.url === request.url;
}

async function consumeClone(response: Response, maximum: number, consume: (chunk: Uint8Array) => void): Promise<boolean> {
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  let bytes = 0;
  let ended = false;
  try {
    reader = response.clone().body?.getReader();
    if (!reader) return true;
    for (;;) {
      // biome-ignore lint/performance/noAwaitInLoops: read only the bounded clone of the already returned response.
      const next = await reader.read();
      if (next.done) {
        ended = true;
        return true;
      }
      bytes += next.value.byteLength;
      if (bytes > maximum) return false;
      consume(next.value);
    }
  } catch {
    return false;
  } finally {
    if (reader && !ended) void reader.cancel().catch(() => undefined);
  }
}

async function advertises(response: Response, request: Request, endpoint: string): Promise<boolean> {
  if (response.status !== 200 || !sameResponse(response, request)) return false;
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let json = "";
  if (!(await consumeClone(response, MAX_METADATA_BYTES, (chunk) => {
    json += decoder.decode(chunk, { stream: true });
  }))) return false;
  try {
    const value: unknown = JSON.parse(json + decoder.decode());
    return value !== null && typeof value === "object" && !Array.isArray(value) &&
      "authorization_endpoint" in value && value.authorization_endpoint === endpoint;
  } catch {
    return false;
  }
}

/** At most this many pushed requests are remembered; the oldest is forgotten first. */
const MAX_PUSHED = 64;

/** An observation of existing ordinary traffic only; this adapter never requests a Location. */
export function vanaRealClientEntry(configuredAccount: string | undefined, metadataUrl: string) {
  const endpoint = reviewedEndpoint(configuredAccount, metadataUrl);
  const origin = endpoint === null ? null : new URL(endpoint).origin;
  const pushEndpoint = origin === null ? null : `${origin}/api/pdpp/par`;
  const seen = new WeakSet<Response>();
  const ambiguous = new WeakSet<Response>();
  const actual = new WeakMap<Response, { readonly requestSha256: string; readonly pushed: PushedRequestValues | undefined }>();
  /** What each pushed request carried, by the request reference Account answered it with. */
  const pushed = new Map<string, PushedRequestValues>();
  let metadataFlight: object | undefined;
  let discovery: Response | undefined;

  /** Remember what a request pushed to Account carried, keyed by the reference Account answered with. */
  async function notePush(form: URLSearchParams | null, response: Response): Promise<void> {
    if (form === null || response.status !== 201) return;
    const answer: unknown = await response.clone().json().catch(() => undefined);
    const reference = answer !== null && typeof answer === "object" && "request_uri" in answer ? answer.request_uri : undefined;
    if (typeof reference !== "string" || reference.length === 0) return;
    pushed.delete(reference);
    pushed.set(reference, pushedValues(form));
    if (pushed.size > MAX_PUSHED) pushed.delete(pushed.keys().next().value as string);
  }

  return {
    async request(request: Request, send: (outbound: Request) => Promise<Response>): Promise<Response> {
      if (endpoint === null) return send(request);
      const metadata = request.url === metadataUrl && request.method === "GET";
      let flight: object | undefined;
      if (metadata) {
        flight = {};
        metadataFlight = flight;
        discovery = undefined;
      }
      // A request pushed to Account's own endpoint is read from a copy; the original goes on unchanged.
      const push = request.method === "POST" && request.url === pushEndpoint;
      const form = push ? await request.clone().text().then((text) => new URLSearchParams(text), () => null) : null;
      const url = URL.parse(request.url);
      const entry = discovery !== undefined && !ambiguous.has(discovery) && signedOutGet(request) &&
        request.redirect === "manual" && url !== null && url.search.length > 1 && !url.hash &&
        url.href === endpoint + url.search;
      // Leave all ordinary/fallback behavior intact except explicitly omit ambient credentials for the exact Account GET.
      const outbound = entry ? new Request(request, SIGNED_OUT_OPTIONS) : request;
      const response = await send(outbound);
      if (seen.has(response)) {
        ambiguous.add(response);
        actual.delete(response);
      } else {
        seen.add(response);
      }
      if (push) await notePush(form, response);
      if (flight !== undefined && signedOutGet(request) && (await advertises(response, request, endpoint)) && metadataFlight === flight &&
        !ambiguous.has(response)) discovery = response;
      if (entry && !ambiguous.has(response) && signedOutGet(outbound) && outbound.credentials === "omit" &&
        sameResponse(response, outbound)) {
        actual.set(response, {
          requestSha256: hash(outbound.url),
          // The follow carries only the reference; the values it stands for are the ones its own push carried.
          pushed: pushed.get(url?.searchParams.get("request_uri") ?? ""),
        });
      }
      return response;
    },

    async realClientEntry(response: Response): Promise<readonly RealClientEntryCapture[] | null> {
      const binding = actual.get(response);
      if (!binding || origin === null || response.status < 100 || response.status > 599) return null;
      const digest = createHash("sha256");
      const decoder = new TextDecoder("utf-8");
      let body = "";
      if (!(await consumeClone(response, MAX_ENTRY_BYTES, (chunk) => {
        digest.update(chunk);
        body += decoder.decode(chunk, { stream: true });
      }))) return null;
      if (actual.get(response) !== binding) return null;
      body += decoder.decode();
      const location = response.headers.get("location");
      const redirect = response.status >= 300 && response.status < 400;
      const signIn = redirect ? signInContinuation(location, response.url, origin) : null;
      // What the signed-out reply may repeat is the continuation inside `next`; everything else of it is scanned.
      const outside = `${body}\n${signIn === null ? (location ?? "") : signIn.leftover}`;
      const exposure = (values: readonly string[] | undefined) =>
        values === undefined ? "unobserved" as const : repeats(outside, values) ? "present" as const : "none" as const;
      return [{
        provenance: "independent-signed-out-client-entry",
        method: "GET",
        requestSha256: binding.requestSha256,
        status: response.status,
        responseSha256: digest.digest("hex"),
        locationSha256: location === null ? null : hash(location),
        // Only Account's own sign-in redirect is named; a page or other markup cannot establish more by itself.
        surface: signIn !== null ? "sign-in-redirect" : response.status >= 400 ? "error-page" : "unrecognized",
        // The values the pushed request carried, looked for in what this reply says outside the continuation. Without that
        // push in view nothing is known, so nothing is inferred.
        parametersExposure: exposure(binding.pushed?.parameters),
        dataExposure: exposure(binding.pushed?.data),
        continuation: signIn === null ? null : { mode: "next-hop", parametersSha256: parametersDigest(signIn.nextParameters) },
      }];
    },
  };
}
