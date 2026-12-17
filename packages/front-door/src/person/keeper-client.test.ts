import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import { createPersonKeeper } from "./keeper-client.js";

it.each([false, true])(
  "keeps the first assignment when session loss follows it (duplicate reply %s)",
  async (duplicate) => {
    const root = await mkdtemp(join(tmpdir(), "keeper-"));
    const path = join(root, "api");
    const server = createServer((socket) => {
      socket.once("data", (data) => {
        const { id } = JSON.parse(data.toString());
        const sessionId = "only";
        socket.write(
          JSON.stringify({ id, ok: { session: { sessionId }, secret: {} } }) +
            "\n" +
            (duplicate
              ? JSON.stringify({
                  id,
                  ok: { session: { sessionId: "other" }, secret: {} },
                }) +
                "\n" +
                JSON.stringify({
                  event: "session-end",
                  sessionId: "other",
                  reason: "failed",
                }) +
                "\n"
              : "") +
            JSON.stringify({
              event: "session-end",
              sessionId,
              reason: "clock",
            }) +
            "\n",
        );
      });
    });
    server.listen(path);
    await once(server, "listening");
    const keeper = createPersonKeeper(path);
    try {
      const { session } = await keeper.assignment();
      expect(await session.closed).toEqual({ reason: "clock" });
    } finally {
      keeper.close();
      server.close();
      await rm(root, { recursive: true, force: true });
    }
  },
  2000,
);

it("routes simultaneous front assignments and their end events by session", async () => {
  const { createFrontKeeper } = await import("./keeper-client.js");
  const root = await mkdtemp(join(tmpdir(), "keeper-"));
  const path = join(root, "api");
  const server = createServer((socket) => {
    socket.once("data", () => {
      for (const id of [2, 1]) {
        const sessionId = String(id);
        socket.write(
          JSON.stringify({ id, ok: { sessionId } }) +
            "\n" +
            JSON.stringify({
              event: "session-end",
              sessionId,
              reason: id === 1 ? "clock" : "released",
            }) +
            "\n",
        );
      }
    });
  });
  server.listen(path);
  await once(server, "listening");
  const keeper = createFrontKeeper(path);
  try {
    const input = {} as Parameters<typeof keeper.assign>[0];
    const [one, two] = await Promise.all([
      keeper.assign(input),
      keeper.assign(input),
    ]);
    expect(await one.closed).toEqual({ reason: "clock" });
    expect(await two.closed).toEqual({ reason: "released" });
  } finally {
    keeper.close();
    server.close();
    await rm(root, { recursive: true, force: true });
  }
});

it("waits for an assignment past a day and rejects on disconnect", async () => {
  const root = await mkdtemp(join(tmpdir(), "keeper-"));
  const path = join(root, "api");
  const server = createServer();
  server.listen(path);
  await once(server, "listening");
  const keeper = createPersonKeeper(path);
  const [peer] = await once(server, "connection");
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  try {
    const assignment = keeper.assignment();
    let ended = false;
    void assignment.catch(() => {
      ended = true;
    });
    await once(peer, "data");
    vi.advanceTimersByTime(86_400_001);
    await new Promise((resolve) => setImmediate(resolve));
    expect(ended).toBe(false);
    peer.destroy();
    await expect(assignment).rejects.toMatchObject({ reason: "failed" });
  } finally {
    vi.useRealTimers();
    peer.destroy();
    keeper.close();
    server.close();
    await rm(root, { recursive: true, force: true });
  }
});
