import { connect } from "node:net";
import {
  KeeperRefused,
  type FrontKeeper,
  type KeeperEvent,
  type KeeperRequest,
  type KeeperResponse,
  type PersonKeeper,
  type Session,
  type SessionEnd,
} from "../contracts/index.js";

type Op = KeeperRequest["op"];
type ArgsOf<O extends Op> = Extract<KeeperRequest, { op: O }>["args"];
type End = (value: { reason: SessionEnd }) => void;
const MAX_LINE = 1024 * 1024 + 4096;

function openKeeper(socketPath: string) {
  const socket = connect(socketPath);
  const calls = new Map<
    number,
    { op: Op; resolve(value: unknown): void; reject(error: Error): void }
  >();
  const sessions = new Map<string, End>();
  let lastId = 0;

  function gone() {
    socket.destroy();
    for (const { reject } of calls.values())
      reject(new KeeperRefused("failed"));
    calls.clear();
    for (const end of sessions.values()) end({ reason: "peer-closed" });
    sessions.clear();
  }
  socket.on("error", gone);
  socket.on("close", gone);

  // Register synchronously. The next line in the same read can end the session.
  function track(session: Session) {
    session.closed = new Promise((resolve) =>
      sessions.set(session.sessionId, resolve),
    );
  }
  function receive(message: KeeperResponse | KeeperEvent) {
    if ("event" in message) {
      sessions.get(message.sessionId)?.({ reason: message.reason });
      sessions.delete(message.sessionId);
      return;
    }
    const call = calls.get(message.id);
    if (!call) return;
    if ("error" in message) call.reject(new KeeperRefused(message.error));
    else {
      if (call.op === "assign") track(message.ok as Session);
      if (call.op === "assignment")
        track((message.ok as { session: Session }).session);
      call.resolve(message.ok);
    }
    calls.delete(message.id);
  }
  let line = "";
  socket.setEncoding("utf8").on("data", (chunk: string) => {
    try {
      const parts = chunk.split("\n");
      parts[0] = line + parts[0];
      line = parts.pop()!;
      if (Buffer.byteLength(line) > MAX_LINE) return gone();
      for (const part of parts) {
        if (Buffer.byteLength(part) > MAX_LINE) return gone();
        receive(JSON.parse(part));
      }
    } catch {
      gone();
    }
  });

  function call<O extends Op>(op: O, args: ArgsOf<O>): Promise<unknown> {
    const id = ++lastId;
    const text = JSON.stringify({ id, op, args });
    if (socket.destroyed || Buffer.byteLength(text) > MAX_LINE)
      return Promise.reject(new KeeperRefused("failed"));
    function timeout() {
      if (op !== "attestCsr") return gone();
      // A CSR attestation creates no session. Forget just this request so a
      // late reply is ignored and the shared keeper socket stays usable.
      const pending = calls.get(id);
      calls.delete(id);
      pending?.reject(new KeeperRefused("failed"));
    }
    // A spare waits until the keeper assigns it or closes the socket.
    const timer =
      op === "assignment"
        ? undefined
        : setTimeout(timeout, op === "assign" ? 15_000 : 5000);
    return new Promise((resolve, reject) => {
      calls.set(id, { op, resolve, reject });
      socket.write(text + "\n");
    }).finally(() => clearTimeout(timer));
  }
  return {
    call,
    status: () => call("status", {}) as ReturnType<PersonKeeper["status"]>,
    close: gone,
  };
}

export interface PersonKeeperClient extends PersonKeeper {
  close(): void;
}
export function createPersonKeeper(path: string): PersonKeeperClient {
  const { call, status, close } = openKeeper(path);
  return {
    status,
    close,
    assignment: () =>
      call("assignment", {}) as ReturnType<PersonKeeper["assignment"]>,
    ready: async (sessionId) => void (await call("ready", { sessionId })),
    refuse: async (sessionId, reason) =>
      void (await call("refuse", { sessionId, reason })),
  };
}

export function createFrontKeeper(
  path: string,
): FrontKeeper & { close(): void } {
  const { call, status, close } = openKeeper(path);
  return {
    status,
    close,
    openDynamo: (args) =>
      call("openDynamo", args) as ReturnType<FrontKeeper["openDynamo"]>,
    assign: (args) => call("assign", args) as Promise<Session>,
    release: async (sessionId) => void (await call("release", { sessionId })),
    attestCsr: (reportData) =>
      call("attestCsr", {
        reportData: Buffer.from(reportData).toString("hex"),
      }) as Promise<string>,
    info: (reportData) =>
      call("info", {
        reportData: Buffer.from(reportData).toString("hex"),
      }) as ReturnType<FrontKeeper["info"]>,
    async deriveKey(path) {
      const {
        key,
        signatureChain: [first, second],
      } = (await call("deriveKey", { path })) as {
        key: string;
        signatureChain: [string, string];
      };
      return {
        key: Buffer.from(key, "hex"),
        signatureChain: [Buffer.from(first, "hex"), Buffer.from(second, "hex")],
      };
    },
  };
}
