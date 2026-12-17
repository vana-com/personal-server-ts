import type { Socket } from "node:net";
import { createServer, type Server } from "node:https";
import { getRequestListener } from "@hono/node-server";
import { bounded, pause, systemClock } from "./clock.js";
import { createReport, silenceConsole } from "./report.js";
import {
  trustedKeeper,
  approvalCors,
  createFrontDoor,
  unavailable,
  type FrontPorts,
  type FrontSettings,
} from "./service.js";
import { followChain, openTlsKey, signingRequest } from "./tls.js";

export interface Listener {
  port: number;
  drain(deadlineMs: number): Promise<void>;
  drained: Promise<boolean>;
}

interface ListenOptions {
  bind?: string;
  port?: number;
  /** A local test authority. The guest uses Node's public roots. */
  roots?: readonly string[];
  printRequest?(pem: string): void;
}

/** Resolves once the keeper and a verified public chain are both available. */
export async function startFrontDoor(
  settings: FrontSettings,
  ports: FrontPorts,
  options: ListenOptions = {},
): Promise<Listener> {
  const { keeper, host, clock = systemClock, report = createReport() } = ports;
  const hostname = new URL(settings.origin).hostname;
  for (;;) {
    const status = await bounded(clock, keeper.status(), { ms: 5000 });
    if (!trustedKeeper(status)) {
      report("seed-refused");
      throw new Error("Keeper unavailable");
    }
    if (status.seed === "ready") break;
    report("seed-waiting");
    await pause(clock, 1000);
  }
  const key = await bounded(clock, openTlsKey(keeper, hostname));
  const print =
    options.printRequest ?? ((pem: string) => process.stdout.write(pem));
  print(signingRequest(key, hostname));
  const sockets = new Set<Socket>();
  let server: Server | undefined;
  let stop = () => {};
  let flushed = Promise.resolve();
  const service = await createFrontDoor(settings, {
    ...ports,
    report,
    onDrain(ms) {
      stop();
      const listener = server;
      if (!listener) return;
      flushed = new Promise<void>((resolve) => {
        // Public HTTPS is HTTP/1.1. close() stops accepts and lets admitted
        // requests flush their writes. Only the hard deadline resets sockets.
        const force = () => {
          // closeAllConnections misses peers that never finished TLS.
          for (const socket of sockets) socket.destroy();
        };
        const cancel = clock.after(ms, force);
        listener.close(() => {
          cancel();
          resolve();
        });
        if (!ms) force();
      });
    },
  });
  const listener = getRequestListener(
    (request, { incoming }) => {
      // Hono's body limit reconstructs requests without a known length.
      // Native Request cannot copy the Node adapter's lazy request object.
      if (
        request.body &&
        (!request.headers.has("content-length") ||
          request.headers.has("transfer-encoding"))
      ) {
        const { method, headers, body, signal } = request;
        request = new Request(request.url, {
          method,
          headers,
          body,
          signal,
          duplex: "half",
        } as RequestInit);
      }
      return service.fetch(request, incoming.socket.remoteAddress);
    },
    {
      overrideGlobalObjects: false,
      errorHandler: () => approvalCors(unavailable(), settings.approvalUrl),
    },
  );
  const drained = service.drained.then(async (clean) => {
    await flushed;
    return clean;
  });
  return new Promise<Listener>((resolve, reject) => {
    const failed = () => {
      void service.drain(0);
      reject(new Error("Listener unavailable"));
    };
    void drained.then(() => reject(new Error("Drained before startup")));
    stop = followChain({
      key,
      hostname,
      roots: options.roots,
      clock,
      host,
      report,
      use(certificate) {
        if (server) {
          server.setSecureContext(certificate);
          return;
        }
        const https = createServer(
          { ...certificate, requestTimeout: 55_000, headersTimeout: 10_000 },
          listener,
        );
        server = https;
        https.on("connection", (socket) => {
          sockets.add(socket);
          socket.once("close", () => sockets.delete(socket));
        });
        https.on("error", failed);
        https.listen(options.port ?? 443, options.bind ?? "0.0.0.0", () => {
          const address = https.address();
          if (!address || typeof address === "string") return failed();
          report("serving", { ms: performance.now() });
          resolve({
            port: address.port,
            drained,
            async drain(ms) {
              await service.drain(ms);
              await drained;
            },
          });
        });
      },
    });
  });
}

/** Guest process boundary. Only the public CSR bypasses the event writer. */
export async function runFrontDoor(
  settings: FrontSettings,
  ports: FrontPorts,
  roots?: readonly string[],
): Promise<never> {
  const report = ports.report ?? createReport();
  silenceConsole(report);
  function fatal(): never {
    report("fatal");
    process.exit(1);
  }
  process.once("uncaughtException", fatal);
  process.once("unhandledRejection", fatal);
  try {
    const listener = await startFrontDoor(
      settings,
      { ...ports, report },
      { roots },
    );
    process.once("SIGTERM", () => void listener.drain(60_000));
    process.exit((await listener.drained) ? 0 : 1);
  } catch {
    return fatal();
  }
}
