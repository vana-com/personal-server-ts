/** `PersonKeeper` over the keeper's Unix socket: see contracts/keeper.ts. */
import { connect } from "node:net";
import { createInterface } from "node:readline";
import {
  KeeperRefused,
  type KeeperEvent,
  type KeeperRequest,
  type KeeperResponse,
  type OwnerHandoff,
  type PersonKeeper,
  type Session,
  type SessionEnd,
} from "../contracts/index.js";

type Op = KeeperRequest["op"];
type ArgsOf<O extends Op> = Extract<KeeperRequest, { op: O }>["args"];

export interface PersonKeeperClient extends PersonKeeper {
  close(): void;
}

/** A keeper that goes away ends every call and every session. */
export function createPersonKeeper(socketPath: string): PersonKeeperClient {
  const socket = connect(socketPath);
  const calls = new Map<
    number,
    { resolve(value: unknown): void; reject(error: Error): void }
  >();
  // A session-end line can follow the assignment in the same socket read,
  // before the assignment promise resumes. There is only one session.
  let end!: (reason: { reason: SessionEnd }) => void;
  const closed = new Promise<{ reason: SessionEnd }>((resolve) => {
    end = resolve;
  });
  let sessionId: string | undefined;
  let assignmentId: number | undefined;
  let lastId = 0;
  let isGone = false;

  const gone = () => {
    isGone = true;
    for (const { reject } of calls.values())
      reject(new KeeperRefused("failed"));
    calls.clear();
    end({ reason: "peer-closed" });
  };
  socket.on("error", gone);
  socket.on("close", gone);
  const lines = createInterface({ input: socket });
  lines.on("error", gone);
  lines.on("line", (line) => {
    let message: KeeperResponse | KeeperEvent;
    try {
      message = JSON.parse(line) as KeeperResponse | KeeperEvent;
    } catch {
      socket.destroy();
      return;
    }
    if ("event" in message) {
      if (message.sessionId === sessionId) end({ reason: message.reason });
      return;
    }
    const call = calls.get(message.id);
    if (!call) return;
    calls.delete(message.id);
    if ("error" in message) call.reject(new KeeperRefused(message.error));
    else {
      if (message.id === assignmentId)
        sessionId = (message.ok as { session: Session }).session.sessionId;
      call.resolve(message.ok);
    }
  });

  function call<O extends Op>(op: O, args: ArgsOf<O>): Promise<unknown> {
    if (isGone) return Promise.reject(new KeeperRefused("failed"));
    const id = ++lastId;
    if (op === "assignment") assignmentId = id;
    return new Promise((resolve, reject) => {
      calls.set(id, { resolve, reject });
      socket.write(`${JSON.stringify({ id, op, args })}\n`);
    });
  }

  return {
    status: () => call("status", {}) as ReturnType<PersonKeeper["status"]>,
    async assignment() {
      const { session, secret } = (await call("assignment", {})) as {
        session: Omit<Session, "closed">;
        secret: OwnerHandoff;
      };
      return { session: { ...session, closed }, secret };
    },
    ready: async (sessionId) => void (await call("ready", { sessionId })),
    refuse: async (sessionId, reason) =>
      void (await call("refuse", { sessionId, reason })),
    close: () => void socket.destroy(),
  };
}
