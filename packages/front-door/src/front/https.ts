import { createHash } from "node:crypto";
import type { Socket } from "node:net";
import { createServer, type Server } from "node:https";
import { getRequestListener } from "@hono/node-server";
import {
  bounded,
  pause,
  systemClock,
  untilAborted,
  type Clock,
} from "./clock.js";
import { createReport } from "./report.js";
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
}

class StartupDrained extends Error {}

/** Start following drain before the first keeper call. Once the pool opens
 * it owns both the event stream and the acknowledgement. */
export async function startFrontDoor(
  settings: FrontSettings,
  ports: FrontPorts,
  options: ListenOptions = {},
): Promise<Listener> {
  const { host, clock = systemClock, report = createReport() } = ports;
  const watch = new AbortController();
  const startup = new AbortController();
  let ends = 0;
  const follow = async () => {
    while (!watch.signal.aborted) {
      try {
        for await (const event of host.events(watch.signal)) {
          if (watch.signal.aborted) return;
          if (event.type === "drain") {
            ends = clock.now() + event.deadlineMs;
            startup.abort(new StartupDrained());
            return;
          }
        }
      } catch {
        // The launcher repeats a drain for a new subscriber.
      }
      await pause(clock, 1000, watch.signal);
    }
  };
  void follow().catch(() => undefined);
  try {
    return await untilAborted(
      listen(settings, { ...ports, report }, options, startup.signal, () =>
        watch.abort(),
      ),
      startup.signal,
    );
  } catch (error) {
    if (startup.signal.aborted) {
      await acknowledge(host, clock, ends);
      report("drained");
    }
    throw error;
  } finally {
    watch.abort();
  }
}

/** Repeats a lost acknowledgement for as long as the launcher waits for it. */
async function acknowledge(
  host: FrontPorts["host"],
  clock: Clock,
  ends: number,
): Promise<void> {
  for (;;) {
    const ms = Math.min(1000, Math.max(0, ends - clock.now()));
    try {
      return await bounded(clock, host.drained(), { ms });
    } catch (error) {
      if (clock.now() + 100 >= ends) throw error;
      await pause(clock, 100);
    }
  }
}

async function listen(
  settings: FrontSettings,
  ports: FrontPorts,
  options: ListenOptions,
  signal: AbortSignal,
  opening: () => void,
): Promise<Listener> {
  const { keeper, host, clock = systemClock, report = createReport() } = ports;
  const hostname = new URL(settings.origin).hostname;
  for (;;) {
    const status = await bounded(clock, keeper.status(), { ms: 5000, signal });
    if (!trustedKeeper(status)) {
      report("seed-refused");
      throw new Error("Keeper unavailable");
    }
    if (status.seed === "ready") break;
    report("seed-waiting");
    await pause(clock, 1000, signal);
  }
  const key = await bounded(clock, openTlsKey(keeper, hostname), { signal });
  const csr = signingRequest(key, hostname);
  const digest = createHash("sha256").update(csr).digest();
  const refresh = new AbortController();
  const publish = async (signal: AbortSignal) => {
    try {
      const attestationDocument = await bounded(
        clock,
        keeper.attestCsr(digest),
        { signal },
      );
      await bounded(clock, host.publishCsr({ csr, attestationDocument }), {
        signal,
      });
      return 300_000;
    } catch {
      // A publication failure must not keep an existing chain out of service.
      if (!signal.aborted) report("csr-unavailable");
      return 30_000;
    }
  };
  const next = await publish(signal);
  signal.throwIfAborted();
  let cancelRefresh = () => {};
  const schedule = (ms: number) => {
    if (!refresh.signal.aborted)
      cancelRefresh = clock.after(
        ms,
        () => void publish(refresh.signal).then(schedule),
      );
  };
  const sockets = new Set<Socket>();
  let server: Server | undefined;
  let stop = () => {};
  let flushed = Promise.resolve();
  const service = await createFrontDoor(settings, {
    ...ports,
    report,
    beforePoolOpen() {
      signal.throwIfAborted();
      opening();
    },
    onDrain(ms) {
      refresh.abort();
      cancelRefresh();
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
  schedule(next);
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
    void drained.then((clean) =>
      reject(clean ? new StartupDrained() : new Error("Drain failed")),
    );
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

/** Guest process boundary. */
export async function runFrontDoor(
  settings: FrontSettings,
  ports: FrontPorts,
  roots?: readonly string[],
): Promise<never> {
  const report = ports.report ?? createReport();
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
  } catch (error) {
    if (error instanceof StartupDrained) process.exit(0);
    return fatal();
  }
}
