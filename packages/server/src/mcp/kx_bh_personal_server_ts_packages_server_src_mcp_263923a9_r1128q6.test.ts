import { expect, it, vi } from "vitest";
import { openLocalMcpState } from "./local-state.js";
import { openMcpDurableState } from "./durable-state.js";
import { rename } from "node:fs/promises";

vi.mock("./durable-state.js", () => ({ openMcpDurableState: vi.fn() }));
vi.mock("node:fs/promises", () => ({ rename: vi.fn() }));

it("keeps saved MCP connections in place after a temporary read failure", async () => {
  const failure = Object.assign(new Error("temporary read failure"), {
    code: "EIO",
    syscall: "read",
  });
  const savedConnection = { connectionId: "saved-connection" };
  const savedState = {
    connections: { list: vi.fn().mockResolvedValue([savedConnection]) },
  } as unknown as Awaited<ReturnType<typeof openMcpDurableState>>;
  vi.mocked(openMcpDurableState)
    .mockRejectedValueOnce(failure)
    .mockResolvedValueOnce(savedState);
  const state = await openLocalMcpState({
    path: "/fixture/connections.json",
    keyring: { drk: new Uint8Array(32) },
  });
  await expect(state.connections.list()).resolves.toEqual([savedConnection]);
  expect(rename).not.toHaveBeenCalled();
  expect(openMcpDurableState).toHaveBeenCalledTimes(2);
  expect(openMcpDurableState).toHaveBeenNthCalledWith(
    2,
    expect.objectContaining({ path: "/fixture/connections.json" }),
  );
});
