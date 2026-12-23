/**
 * Address-pinned HTTP retrieval for remote declaration documents.
 *
 * `checkDeclarationUrl` rejects private address *literals* in a URL. A
 * hostname can still resolve to a private address, or resolve to a public one
 * when checked and a private one when connected (DNS rebinding). This module
 * closes both: every connection attempt resolves the host once, rejects the
 * attempt if any resolved address is non-public, and hands the socket only the
 * addresses it checked. There is no second lookup between check and connect,
 * so there is nothing to rebind.
 *
 * The check runs inside the `lookup` hook of `node:http(s).request`, which is
 * the one place the socket asks "where do I connect?". Redirects are followed
 * by the caller (`retrieveDeclaration`), which issues a fresh request per hop,
 * so each hop gets its own fresh resolution and check.
 */
import { lookup as dnsLookup } from "node:dns/promises";
import * as http from "node:http";
import * as https from "node:https";
import { isIP } from "node:net";
import { Readable } from "node:stream";
import { PrivateAddressError } from "./declaration-fetch-errors.js";

export {
  PRIVATE_ADDRESS_ERROR_CODE,
  PrivateAddressError,
  isPrivateAddressError,
} from "./declaration-fetch-errors.js";

export interface ResolvedAddress {
  address: string;
  family: 4 | 6;
}

/** Resolve a hostname to all of its addresses. Injected in tests. */
export type DeclarationResolver = (
  hostname: string,
) => Promise<ResolvedAddress[]>;

export const defaultDeclarationResolver: DeclarationResolver = async (host) => {
  const results = await dnsLookup(host, { all: true, verbatim: true });
  return results.map((r) => ({
    address: r.address,
    family: r.family === 6 ? 6 : 4,
  }));
};

function parseIPv4(text: string): number[] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  return parts.every((p) => p <= 255) ? parts : null;
}

/** Parse an IPv6 text address (with optional embedded IPv4 tail) to 16 bytes. */
function parseIPv6(text: string): number[] | null {
  let s = text.toLowerCase();
  const zone = s.indexOf("%");
  if (zone !== -1) s = s.slice(0, zone);
  const tailStart = s.lastIndexOf(":");
  const v4Tail = parseIPv4(s.slice(tailStart + 1));
  if (v4Tail) {
    const hi = ((v4Tail[0] << 8) | v4Tail[1]).toString(16);
    const lo = ((v4Tail[2] << 8) | v4Tail[3]).toString(16);
    s = `${s.slice(0, tailStart + 1)}${hi}:${lo}`;
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const groups = [
    ...head,
    ...Array<string>(halves.length === 2 ? missing : 0).fill("0"),
    ...tail,
  ];
  if (groups.length !== 8) return null;
  const bytes: number[] = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    const v = Number.parseInt(g, 16);
    bytes.push(v >> 8, v & 0xff);
  }
  return bytes;
}

function isPrivateIPv4(b: number[]): boolean {
  const [a, c] = b;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && c >= 64 && c <= 127) return true; // 100.64/10 shared (CGNAT)
  if (a === 169 && c === 254) return true; // link-local, cloud metadata
  if (a === 172 && c >= 16 && c <= 31) return true;
  if (a === 192 && c === 168) return true;
  if (a === 192 && c === 0 && b[2] === 0) return true; // 192.0.0.0/24
  if (a === 198 && (c === 18 || c === 19)) return true; // benchmarking
  if (a >= 224) return true; // multicast, reserved, broadcast
  return false;
}

/**
 * True when `address` is anything but a public unicast address: private,
 * loopback, link-local, unique-local, unspecified, multicast or reserved, for
 * IPv4 and IPv6, including IPv4 carried inside IPv6 (mapped, compatible,
 * NAT64). Text that does not parse as an address is treated as non-public.
 */
export function isNonPublicAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 4) {
    const b = parseIPv4(address);
    return b === null || isPrivateIPv4(b);
  }
  if (family === 6) {
    const b = parseIPv6(address);
    if (b === null) return true;
    const embeddedV4 = b.slice(12);
    const zeroPrefix10 = b.slice(0, 10).every((x) => x === 0);
    if (zeroPrefix10 && b[10] === 0 && b[11] === 0) {
      // ::/96 covers ::, ::1 and IPv4-compatible addresses: none is public.
      return true;
    }
    if (zeroPrefix10 && b[10] === 0xff && b[11] === 0xff) {
      return isPrivateIPv4(embeddedV4); // ::ffff:a.b.c.d
    }
    // 64:ff9b::/96 NAT64 carries an IPv4 address in its tail.
    if (
      b[0] === 0x00 &&
      b[1] === 0x64 &&
      b[2] === 0xff &&
      b[3] === 0x9b &&
      b.slice(4, 12).every((x) => x === 0)
    ) {
      return isPrivateIPv4(embeddedV4);
    }
    // Transition and special-purpose ranges that can reach IPv4 space or are
    // never public; the same set as the client-document fetch blocks.
    if (b[0] === 0x20 && b[1] === 0x02) return true; // 2002::/16 6to4
    if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0x00 && b[3] === 0x00) {
      return true; // 2001::/32 Teredo
    }
    if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0x0d && b[3] === 0xb8) {
      return true; // 2001:db8::/32 documentation
    }
    if (
      b[0] === 0x00 &&
      b[1] === 0x64 &&
      b[2] === 0xff &&
      b[3] === 0x9b &&
      b[4] === 0x00 &&
      b[5] === 0x01
    ) {
      return true; // 64:ff9b:1::/48 NAT64 local-use
    }
    if (b[0] === 0xfe && (b[1] & 0xc0) === 0xc0) return true; // fec0::/10 site-local
    if ((b[0] & 0xfe) === 0xfc) return true; // fc00::/7 unique-local
    if (b[0] === 0xfe && (b[1] & 0xc0) === 0x80) return true; // fe80::/10
    if (b[0] === 0xff) return true; // multicast
    return false;
  }
  return true;
}

type LookupCallback = (
  err: NodeJS.ErrnoException | null,
  address: string | ResolvedAddress[],
  family?: number,
) => void;

/**
 * A `lookup` for `net.connect` that resolves once, validates every address,
 * and returns only validated addresses. The socket connects to exactly these.
 */
export function createPinningLookup(resolve: DeclarationResolver) {
  return (
    hostname: string,
    options: { all?: boolean } | number | undefined,
    callback: LookupCallback,
  ): void => {
    const wantAll = typeof options === "object" && options?.all === true;
    resolve(hostname).then(
      (addresses) => {
        const bad = addresses.find((a) => isNonPublicAddress(a.address));
        if (addresses.length === 0 || bad) {
          callback(
            new PrivateAddressError(
              hostname,
              bad?.address,
            ) as NodeJS.ErrnoException,
            "",
          );
          return;
        }
        if (wantAll) callback(null, addresses);
        else callback(null, addresses[0].address, addresses[0].family);
      },
      (err: unknown) =>
        callback(
          err instanceof Error
            ? (err as NodeJS.ErrnoException)
            : new Error(String(err)),
          "",
        ),
    );
  };
}

/** The slice of `http.request` this module uses; injected in tests. */
export type RequestFn = (
  options: http.RequestOptions & { lookup?: unknown; protocol?: string },
  callback: (res: http.IncomingMessage) => void,
) => http.ClientRequest;

const NULL_BODY_STATUSES = new Set([101, 204, 205, 304]);

export interface PinnedFetcherOptions {
  resolver?: DeclarationResolver;
  /** Replaces `https.request` / `http.request`. Tests only. */
  request?: RequestFn;
}

/**
 * A `DeclarationFetcher`-shaped function that connects only to addresses it
 * has checked. Redirects are returned, not followed (`redirect: "manual"`).
 */
export function createPinnedDeclarationFetcher(
  opts: PinnedFetcherOptions = {},
): (
  url: string,
  init: { redirect: "manual"; signal: AbortSignal },
) => Promise<Response> {
  const lookup = createPinningLookup(
    opts.resolver ?? defaultDeclarationResolver,
  );
  return (rawUrl, init) =>
    new Promise<Response>((resolve, reject) => {
      const url = new URL(rawUrl);
      const bare = url.hostname.startsWith("[")
        ? url.hostname.slice(1, -1)
        : url.hostname;
      // net.connect skips `lookup` for address literals, so check them here.
      if (isIP(bare) !== 0 && isNonPublicAddress(bare)) {
        reject(new PrivateAddressError(bare, bare));
        return;
      }
      const secure = url.protocol === "https:";
      const doRequest: RequestFn =
        opts.request ?? ((o, cb) => (secure ? https : http).request(o, cb));
      const req = doRequest(
        {
          protocol: url.protocol,
          hostname: bare,
          port: url.port || undefined,
          path: `${url.pathname}${url.search}`,
          method: "GET",
          headers: { accept: "application/json" },
          signal: init.signal,
          lookup,
        },
        (res) => {
          const headers = new Headers();
          for (const [k, v] of Object.entries(res.headers)) {
            if (Array.isArray(v)) for (const item of v) headers.append(k, item);
            else if (v !== undefined) headers.set(k, v);
          }
          const status = res.statusCode ?? 502;
          resolve(
            new Response(
              NULL_BODY_STATUSES.has(status)
                ? null
                : (Readable.toWeb(res) as unknown as ReadableStream),
              { status, headers },
            ),
          );
        },
      );
      req.on("error", reject);
      req.end();
    });
}
