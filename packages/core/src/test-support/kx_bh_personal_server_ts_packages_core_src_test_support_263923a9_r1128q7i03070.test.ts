import { spawn } from "node:child_process";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import { expect, it, vi } from "vitest";
import { run } from "./memory-oracle.js";

vi.mock("node:child_process", () => ({ spawn: vi.fn() }));

it("preserves split UTF-8 in the child failure message", async () => {
  const child = Object.assign(new EventEmitter(), {
    stdout: new PassThrough(),
    stderr: new PassThrough(),
  });
  vi.mocked(spawn).mockReturnValue(
    child as unknown as ReturnType<typeof spawn>,
  );
  const result = run({ module: "fixture.mjs", exportName: "fixture" });
  const bytes = Buffer.from("échec", "utf8");
  child.stderr.write(bytes.subarray(0, 1));
  child.stderr.end(bytes.subarray(1));
  child.stdout.end();
  child.emit("close", 1, null);
  await expect(result).rejects.toThrow(/échec/);
});
