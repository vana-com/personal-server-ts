/**
 * The launcher's side of HostControl, as plain HTTP/1.1. It listens on the
 * front door's gateway address only, and the firewall lets only the front door
 * reach it. The private Unix socket serves the CSR and commits staged chains.
 * Neither the CSR nor other caller-supplied text goes in launcher events.
 */

import { once } from "node:events";
import {
  createServer,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import type { TlsCsr } from "../contracts/index.js";
import { HOST_ERRORS, HostError } from "./errors.js";
import type { Launcher } from "./launcher.js";
import type { Log } from "./log.js";

/** An attestation document in base64 is about 7 KB. */
const MAX_BODY = 64 * 1024;
/** A reader that is this far behind is cut off; it reconnects and lists. */
const MAX_UNREAD_EVENTS = 64 * 1024;
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;

const CSR =
  /^-----BEGIN CERTIFICATE REQUEST-----\n[A-Za-z0-9+/=\n]+\n-----END CERTIFICATE REQUEST-----\n$/;

export interface ControlServer {
  listen(
    port: number,
    address: string,
    operatorSocket?: string,
  ): Promise<number>;
  /** Resets what is open. The front door behind it is gone. */
  dropConnections(): void;
  close(): Promise<void>;
}

type Handler = (
  req: IncomingMessage,
  res: ServerResponse,
  signal: AbortSignal,
) => Promise<void>;

export function createControlServer(
  launcher: Launcher,
  log: Log,
): ControlServer {
  const routes: Record<string, Handler> = {
    async "POST /v1/drained"(_req, res) {
      launcher.acknowledgeDrain();
      res.writeHead(204).end();
    },
    async "POST /v1/sandboxes"(_req, res, signal) {
      const slot = await launcher.start(signal);
      // Gone while the sandbox became ready: nobody knows this slot.
      if (signal.aborted) return launcher.stop(slot.slotId);
      sendJson(res, 201, slot);
    },
    async "GET /v1/sandboxes"(_req, res) {
      sendJson(res, 200, await launcher.list());
    },
    async "GET /v1/events"(_req, res, signal) {
      const events = launcher.events(signal);
      res.writeHead(200, { "content-type": "application/x-ndjson" });
      res.flushHeaders();
      for await (const event of events) {
        res.write(`${JSON.stringify(event)}\n`);
        if (res.writableLength > MAX_UNREAD_EVENTS) return void res.destroy();
      }
    },
    async "POST /v1/kms/decrypt"(req, res) {
      const { blob, attestationDocument } = await readObject(req);
      if (
        blob !== "seed" ||
        typeof attestationDocument !== "string" ||
        !BASE64.test(attestationDocument)
      )
        throw new HostError("bad-request");
      sendJson(
        res,
        200,
        await launcher.kmsDecrypt({ blob, attestationDocument }),
      );
    },
    async "POST /v1/tls-csr"(req, res, signal) {
      const bundle = await readCsr(req);
      if (signal.aborted) return;
      await launcher.publishCsr(bundle);
      res.writeHead(204).end();
    },
    async "GET /v1/tls-csr"(_req, res) {
      res.setHeader("cache-control", "no-store");
      sendJson(res, 200, launcher.tlsCsr());
    },
    async "GET /v1/tls-chain"(_req, res) {
      const chain = await launcher.tlsChain();
      res.writeHead(200, { "content-type": "application/x-pem-file" });
      res.end(chain);
    },
    async "POST /v1/metrics"(req, res) {
      await launcher.metrics(await readObject(req));
      res.writeHead(204).end();
    },
  };

  function handle(
    req: IncomingMessage,
    res: ServerResponse,
    handler: Handler = answer,
  ) {
    const gone = new AbortController();
    res.on("close", () => gone.abort());
    void handler(req, res, gone.signal).catch((error: unknown) => {
      const status = error instanceof HostError ? HOST_ERRORS[error.code] : 500;
      if (status === 500) log({ event: "control-error", status });
      if (res.headersSent || res.destroyed) return void res.destroy();
      const code = error instanceof HostError ? error.code : "failed";
      sendJson(res, status, { error: code });
    });
  }
  const server = createServer(handle);
  server.maxConnections = 128;
  // Keep the commit off the guest TCP routes, even for the front.
  const commit: Handler = async (req, res, signal) => {
    const { csr, id } = await readObject(req);
    if (signal.aborted) return;
    if (typeof csr !== "string" || typeof id !== "string")
      throw new HostError("bad-request");
    launcher.commitTlsChain(csr, id);
    res.writeHead(204).end();
  };
  const operator = createServer((req, res) => {
    if (req.method === "GET" && req.url === "/v1/tls-csr") handle(req, res);
    else if (req.method === "PUT" && req.url === "/v1/tls-chain")
      handle(req, res, commit);
    else sendJson(res, 404, { error: "not-found" });
  });
  operator.maxConnections = 4;

  async function answer(
    req: IncomingMessage,
    res: ServerResponse,
    signal: AbortSignal,
  ) {
    const path = req.url ?? "";
    const slotId = /^\/v1\/sandboxes\/([\w-]{1,64})$/.exec(path)?.[1];
    if (slotId && req.method === "DELETE") {
      await launcher.stop(slotId);
      return void res.writeHead(204).end();
    }
    const route = `${req.method} ${path}`;
    if (!Object.hasOwn(routes, route)) throw new HostError("not-found");
    await routes[route]!(req, res, signal);
  }

  return {
    async listen(port, address, operatorSocket) {
      if (operatorSocket) {
        operator.listen(operatorSocket);
        await once(operator, "listening");
      }
      server.listen(port, address);
      await once(server, "listening");
      const bound = server.address();
      return typeof bound === "object" && bound ? bound.port : port;
    },
    dropConnections: () => server.closeAllConnections(),
    async close() {
      await Promise.all(
        [server, operator].map(async (listener) => {
          if (!listener.listening) return;
          const closed = once(listener, "close");
          listener.close();
          listener.closeAllConnections();
          await closed;
        }),
      );
    },
  };
}

function sendJson(res: ServerResponse, status: number, body: unknown) {
  const text = JSON.stringify(body);
  // With a length, because the keeper reads no chunked answers.
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(text),
  });
  res.end(text);
}

async function readObject(
  req: IncomingMessage,
): Promise<Record<string, unknown>> {
  let text = "";
  for await (const chunk of req.setEncoding("utf8")) {
    text += chunk;
    if (text.length > MAX_BODY) throw new HostError("bad-request");
  }
  try {
    const value: unknown = JSON.parse(text);
    if (typeof value === "object" && value !== null && !Array.isArray(value))
      return value as Record<string, unknown>;
  } catch {
    // Same answer as for any other body that is not an object.
  }
  throw new HostError("bad-request");
}

export async function readCsr(req: IncomingMessage): Promise<TlsCsr> {
  const { csr, attestationDocument } = await readObject(req);
  if (
    typeof csr !== "string" ||
    csr.length > 4096 ||
    !CSR.test(csr) ||
    typeof attestationDocument !== "string" ||
    attestationDocument.length > 32768 ||
    attestationDocument.length % 2 ||
    !/^[0-9a-f]+$/.test(attestationDocument)
  )
    throw new HostError("bad-request");
  return { csr, attestationDocument };
}
