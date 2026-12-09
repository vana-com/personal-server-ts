// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// A forwarding proxy for a throwaway server. It touches no product code and none of the product's stored data.
// It copies each request to the upstream server and each answer back to the caller (bodies whole; hop-by-hop fields
// dropped; a length is added when the body was chunked), and keeps a record of both. `receivedAt` is ingress only;
// `forwardedAt` is set once the upstream began to answer. It never answers for the product: every status a case reads is the product's own.
//
// `hold` pauses the next matching request after it arrives at the proxy and before it is forwarded, so a case can
// act through an ordinary route while that request is still undecided. `release` forwards it unchanged.

import { createServer, request as httpRequest, type IncomingHttpHeaders, type Server } from "node:http";
import type { AddressInfo } from "node:net";

export interface RecordedExchange {
  readonly id: number;
  readonly method: string;
  readonly path: string;
  readonly requestHeaders: IncomingHttpHeaders;
  readonly requestBody: Buffer;
  /** When the request reached the proxy. This is ingress only: it says nothing about the server having seen it. */
  readonly receivedAt: number;
  /** The origin the request was forwarded to; absent until it was forwarded. */
  readonly servedBy?: string;
  /** Absent until the upstream accepted the request (its answer began). A request that never reached it has none. */
  readonly forwardedAt?: number;
  /** Absent until the upstream answered. */
  readonly status?: number;
  readonly responseHeaders?: IncomingHttpHeaders;
  readonly responseBody?: Buffer;
  readonly respondedAt?: number;
}

export interface RequestHold {
  /** True when a matching request arrived within the bound, false when none did. */
  readonly started: Promise<boolean>;
  readonly release: () => Promise<void>;
}

export interface RecordingProxy {
  readonly url: string;
  readonly exchanges: () => readonly RecordedExchange[];
  readonly hold: (match: (request: Pick<RecordedExchange, "method" | "path" | "requestBody"> & {
    /** The raw `[name, value, ...]` the proxy would send on: hop-by-hop fields dropped, length added. */
    readonly forwardedHeaders: readonly string[];
  }) => boolean, waitMs?: number) => RequestHold;
  readonly close: () => Promise<void>;
}

interface Pending {
  readonly match: Parameters<RecordingProxy["hold"]>[0];
  readonly arrived: (forward: () => void) => void;
}

// Hop-by-hop fields (RFC 9110 section 7.6.1) belong to one connection, so a transparent proxy does not pass them on.
// The fields a Connection header names are hop-by-hop too. Content-Length is set again from the buffered body.
const HOP_BY_HOP = new Set([
  "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer",
  "transfer-encoding", "upgrade",
]);

/**
 * Raw `[name, value, name, value, ...]` as received: duplicate fields stay separate and each name keeps its case.
 * Hop-by-hop fields are dropped. The body was buffered whole, so a chunked message goes on with its length instead.
 */
export function forwardableRawHeaders(raw: readonly string[], bodyLength: number): string[] {
  const named = new Set<string>();
  for (let i = 0; i + 1 < raw.length; i += 2)
    if (raw[i]!.toLowerCase() === "connection")
      for (const token of raw[i + 1]!.split(",")) named.add(token.trim().toLowerCase());
  const out: string[] = [];
  let hasLength = false;
  for (let i = 0; i + 1 < raw.length; i += 2) {
    const name = raw[i]!;
    const key = name.toLowerCase();
    if (HOP_BY_HOP.has(key) || named.has(key)) continue;
    if (key === "content-length") hasLength = true;
    out.push(name, raw[i + 1]!);
  }
  if (!hasLength && bodyLength > 0) out.push("Content-Length", String(bodyLength));
  return out;
}

/** The upstream may be named after the proxy starts: the proxy is up before the server it fronts has a port. */
export async function startRecordingProxy(upstream: string | (() => string), port = 0): Promise<RecordingProxy> {
  const log: RecordedExchange[] = [];
  const pending: Pending[] = [];
  let nextId = 0;

  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const body = Buffer.concat(chunks);
      const id = nextId++;
      const method = req.method ?? "GET";
      const path = req.url ?? "/";
      const entry: { -readonly [K in keyof RecordedExchange]: RecordedExchange[K] } = {
        id, method, path, requestHeaders: req.headers, requestBody: body, receivedAt: Date.now(),
      };
      log.push(entry);
      const forward = () => {
        // A request that reaches the proxy before the server it fronts is named fails alone; the proxy stays up.
        let target: URL;
        try { target = new URL(typeof upstream === "string" ? upstream : upstream()); } catch { res.destroy(); return; }
        entry.servedBy = target.origin;
        const out = httpRequest(
          { host: target.hostname, port: target.port, method, path, headers: forwardableRawHeaders(req.rawHeaders, body.length) },
          (answer) => {
            entry.forwardedAt = Date.now();
            const parts: Buffer[] = [];
            answer.on("data", (chunk: Buffer) => parts.push(chunk));
            answer.on("end", () => {
              const payload = Buffer.concat(parts);
              entry.status = answer.statusCode ?? 502;
              entry.responseHeaders = answer.headers;
              entry.responseBody = payload;
              entry.respondedAt = Date.now();
              res.writeHead(answer.statusCode ?? 502, forwardableRawHeaders(answer.rawHeaders, payload.length));
              res.end(payload);
            });
          },
        );
        out.on("error", () => { res.destroy(); });
        out.end(body);
      };
      const index = pending.findIndex((hold) => hold.match({ method, path, forwardedHeaders: forwardableRawHeaders(req.rawHeaders, body.length), requestBody: body }));
      if (index === -1) return forward();
      const [hold] = pending.splice(index, 1);
      hold?.arrived(forward);
    });
  });
  await new Promise<void>((ok, fail) => {
    server.once("error", fail);
    server.listen(port, "127.0.0.1", ok);
  });
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  return {
    url,
    exchanges: () => log,
    hold: (match, waitMs = 10_000) => {
      let forward: (() => void) | undefined;
      let settled = false;
      let released = false;
      let arrive!: (arrived: boolean) => void;
      const started = new Promise<boolean>((resolve) => { arrive = resolve; });
      const disarm = () => {
        const at = pending.indexOf(entry);
        if (at !== -1) pending.splice(at, 1);
      };
      const settle = (arrived: boolean) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        arrive(arrived);
      };
      const entry: Pending = { match, arrived: (go) => { forward = go; settle(true); } };
      pending.push(entry);
      const timer = setTimeout(() => { disarm(); settle(false); }, waitMs);
      return {
        started,
        // One-shot: the held request is forwarded at most once, however often this is called. A release before any
        // request arrived disarms the hold, so that request passes unheld and `started` is false at once.
        release: async () => {
          if (released) return;
          released = true;
          disarm();
          settle(false);
          const go = forward;
          forward = undefined;
          go?.();
        },
      };
    },
    close: () => new Promise<void>((ok) => { server.closeAllConnections(); server.close(() => ok()); }),
  };
}
