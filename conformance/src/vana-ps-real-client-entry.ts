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
  readonly surface: "error-page" | "unrecognized";
  readonly parametersExposure: "unobserved";
  readonly dataExposure: "unobserved";
  readonly continuation: null;
}

function reviewedEndpoint(configured: string | undefined, metadataUrl: string): string | null {
  const account = configured === undefined ? null : URL.parse(configured);
  if (!account || (account.protocol !== "http:" && account.protocol !== "https:")) return null;
  if (configured !== account.origin && configured !== `${account.origin}/`) return null;
  if (account.origin === URL.parse(metadataUrl)?.origin) return null;
  return `${account.origin}/pdpp/authorize`;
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

/** An observation of existing ordinary traffic only; this adapter never requests a Location. */
export function vanaRealClientEntry(configuredAccount: string | undefined, metadataUrl: string) {
  const endpoint = reviewedEndpoint(configuredAccount, metadataUrl);
  const seen = new WeakSet<Response>();
  const ambiguous = new WeakSet<Response>();
  const actual = new WeakMap<Response, { readonly requestSha256: string }>();
  let metadataFlight: object | undefined;
  let discovery: Response | undefined;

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
      if (flight !== undefined && signedOutGet(request) && (await advertises(response, request, endpoint)) && metadataFlight === flight &&
        !ambiguous.has(response)) discovery = response;
      if (entry && !ambiguous.has(response) && signedOutGet(outbound) && outbound.credentials === "omit" &&
        sameResponse(response, outbound)) actual.set(response, { requestSha256: hash(outbound.url) });
      return response;
    },

    async realClientEntry(response: Response): Promise<readonly RealClientEntryCapture[] | null> {
      const binding = actual.get(response);
      if (!binding || response.status < 100 || response.status > 599) return null;
      const digest = createHash("sha256");
      if (!(await consumeClone(response, MAX_ENTRY_BYTES, (chunk) => { digest.update(chunk); }))) return null;
      if (actual.get(response) !== binding) return null;
      const location = response.headers.get("location");
      return [{
        provenance: "independent-signed-out-client-entry",
        method: "GET",
        requestSha256: binding.requestSha256,
        status: response.status,
        responseSha256: digest.digest("hex"),
        locationSha256: location === null ? null : hash(location),
        // A URL or generic markup cannot establish sign-in or an authorization page by itself.
        surface: response.status >= 400 ? "error-page" : "unrecognized",
        // The kit has no independent rendering/data/retention witness. Never infer a clean result or echo the request.
        parametersExposure: "unobserved",
        dataExposure: "unobserved",
        continuation: null,
      }];
    },
  };
}
