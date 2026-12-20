// A small client for the keeper's socket, as in ../../../src/contracts/keeper.ts.
import net from "node:net";
import readline from "node:readline";

export function connectKeeper() {
  const socket = net.connect(process.env.KEEPER_SOCKET);
  const waiting = new Map();
  const ended = new Map();
  let next = 0;
  readline.createInterface({ input: socket }).on("line", (line) => {
    const message = JSON.parse(line);
    if (message.event === "session-end") {
      ended.get(message.sessionId)?.(message.reason);
      return;
    }
    const { resolve, reject } = waiting.get(message.id);
    waiting.delete(message.id);
    if (message.error) reject(new Error(message.error));
    else resolve(message.ok);
  });
  return {
    call: (op, args = {}) =>
      new Promise((resolve, reject) => {
        const id = ++next;
        waiting.set(id, { resolve, reject });
        socket.write(JSON.stringify({ id, op, args }) + "\n");
      }),
    /** Call before the session can end. */
    closed: (sessionId) =>
      new Promise((resolve) => ended.set(sessionId, resolve)),
  };
}
