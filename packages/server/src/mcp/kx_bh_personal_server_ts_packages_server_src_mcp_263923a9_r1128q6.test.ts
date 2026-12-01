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
  vi.mocked(openMcpDurableState).mockRejectedValueOnce(failure);
  await expect(
    openLocalMcpState({
      path: "/fixture/connections.json",
      masterKey: new Uint8Array(32),
    }),
  ).rejects.toBe(failure);
  expect(rename).not.toHaveBeenCalled();
  expect(openMcpDurableState).toHaveBeenCalledTimes(1);
});
