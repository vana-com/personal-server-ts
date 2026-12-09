// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// A forwarding proxy for a throwaway server. It touches no product code and none of the product's stored data.
// It copies each request to the upstream server and each answer back to the caller, byte for byte, and keeps a
// record of both. It never answers for the product: every status a case reads is the product's own.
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
  readonly receivedAt: number;
  /** When the proxy sent the request on to the upstream server. Absent until it did (a held request waits). */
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
  readonly hold: (match: (request: Pick<RecordedExchange, "method" | "path" | "requestBody">) => boolean, waitMs?: number) => RequestHold;
  readonly close: () => Promise<void>;
}

interface Pending {
  readonly match: Parameters<RecordingProxy["hold"]>[0];
  readonly arrived: (forward: () => void) => void;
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
        if (entry.forwardedAt !== undefined) return;
        entry.forwardedAt ??= Date.now();
        const target = new URL(typeof upstream === "string" ? upstream : upstream());
        const out = httpRequest(
          { host: target.hostname, port: target.port, method, path, headers: req.headers },
          (answer) => {
            const parts: Buffer[] = [];
            answer.on("data", (chunk: Buffer) => parts.push(chunk));
            answer.on("end", () => {
              const payload = Buffer.concat(parts);
              entry.status = answer.statusCode ?? 502;
              entry.responseHeaders = answer.headers;
              entry.responseBody = payload;
              entry.respondedAt = Date.now();
              res.writeHead(answer.statusCode ?? 502, answer.rawHeaders as unknown as string[]);
              res.end(payload);
            });
          },
        );
        out.on("error", () => { res.destroy(); });
        out.end(body);
      };
      const index = pending.findIndex((hold) => hold.match({ method, path, requestBody: body }));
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
      let released = false;
      let arrive!: (arrived: boolean) => void;
      const started = new Promise<boolean>((resolve) => { arrive = resolve; });
      const entry: Pending = {
        match,
        arrived: (go) => { forward = go; if (released) go(); arrive(true); },
      };
      pending.push(entry);
      const timer = setTimeout(() => {
        const at = pending.indexOf(entry);
        if (at !== -1) pending.splice(at, 1);
        arrive(false);
      }, waitMs);
      void started.then(() => clearTimeout(timer));
      return {
        started,
        release: async () => {
          if (released) return;
          released = true;
          const at = pending.indexOf(entry);
          if (at !== -1) pending.splice(at, 1);
          forward?.();
        },
      };
    },
    close: () => new Promise<void>((ok) => { server.closeAllConnections(); server.close(() => ok()); }),
  };
}
