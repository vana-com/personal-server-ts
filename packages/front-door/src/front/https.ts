import { createServer, type Server } from "node:https";
import { getRequestListener } from "@hono/node-server";
import { pause, systemClock } from "./clock.js";
import { createReport, silenceConsole } from "./report.js";
import {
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
  drained: Promise<void>;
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
    const status = await keeper.status();
    if (
      status.role !== "front" ||
      status.seed === "refused" ||
      Math.abs(status.clockDriftMs) > 5000
    ) {
      report("seed-refused");
      throw new Error("Keeper unavailable");
    }
    if (status.seed === "ready") break;
    report("seed-waiting");
    await pause(clock, 1000);
  }
  const key = await openTlsKey(keeper, hostname);
  const print =
    options.printRequest ?? ((pem: string) => process.stdout.write(pem));
  print(signingRequest(key, hostname));
  const service = await createFrontDoor(settings, { ...ports, report });
  const listener = getRequestListener(
    (request, { incoming }) =>
      service.fetch(request, incoming.socket.remoteAddress),
    {
      overrideGlobalObjects: false,
      errorHandler: () => approvalCors(unavailable(), settings.approvalUrl),
    },
  );
  let server: Server | undefined;
  let stop = () => {};
  const drained = service.drained.then(() => {
    stop();
    server?.close();
    server?.closeAllConnections();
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
        https.on("error", failed);
        https.listen(options.port ?? 443, options.bind ?? "0.0.0.0", () => {
          const address = https.address();
          if (!address || typeof address === "string") return failed();
          report("serving");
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
    const listener = await startFrontDoor(settings, { ...ports, report });
    process.once("SIGTERM", () => void listener.drain(60_000));
    await listener.drained;
    process.exit(0);
  } catch {
    return fatal();
  }
}
