import { fork } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, expect, it } from "vitest";
import { closeWorldDrivers, tempDbFile } from "./log-world.test-utils.js";

afterEach(closeWorldDrivers);

function worker(dbFile: string, boundary: string) {
  const child = fork(
    fileURLToPath(
      new URL("./log-recovery-child.test-utils.ts", import.meta.url),
    ),
    [dbFile, boundary],
    {
      execArgv: ["--import", "tsx"],
      stdio: ["ignore", "ignore", "pipe", "ipc"],
    },
  );
  let stderr = "";
  child.stderr?.on("data", (bytes) => {
    stderr += String(bytes);
  });
  return new Promise<void>((resolve, reject) => {
    let reached = false;
    const timer = setTimeout(() => child.kill("SIGKILL"), 15_000);
    child.on("message", (value) => {
      reached = (value as { point: string }).point === boundary;
      child.kill("SIGKILL");
    });
    child.once("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
    child.once("exit", (code, signal) => {
      clearTimeout(timer);
      if (boundary === "resume" ? code === 0 : reached && signal === "SIGKILL")
        resolve();
      else reject(new Error(`${boundary} exited ${code ?? signal}: ${stderr}`));
    });
  });
}

it.each(["prepare", "put-1", "put-2", "cas", "reply"])(
  "recovers the exact durable attempt after SIGKILL at %s",
  async (boundary) => {
    const dbFile = tempDbFile();
    const folder = dirname(dbFile);
    const read = (file: string) =>
      JSON.parse(readFileSync(join(folder, file), "utf8"));
    await worker(dbFile, boundary);
    const sealedBefore = readdirSync(folder).filter((name) =>
      name.startsWith("object-"),
    );
    expect(sealedBefore).toHaveLength(
      boundary === "prepare" ? 0 : boundary === "put-1" ? 1 : 2,
    );
    await worker(dbFile, "resume");
    const { attemptBefore, pending, settled, floor, synchronous } =
      read("proof.json");
    expect(synchronous).toEqual([{ synchronous: 2 }]);
    expect(pending).toEqual(attemptBefore);
    expect(settled).toEqual([]);
    expect(floor).toBe(1);
    expect(read("accepted.json")).toEqual(read("prepared.json"));
    const integrity = JSON.parse(attemptBefore[0].integrity);
    expect(integrity.runCoverage).toEqual([
      {
        runId: "original",
        endSha256: expect.stringMatching(/^0x[0-9a-f]{64}$/),
        streams: [{ stream: "s0", watermark: expect.any(Number) }],
      },
    ]);
    expect(integrity.objects).toHaveLength(2);
    for (const object of integrity.objects) {
      const key = object.name.includes("/")
        ? object.name
        : `pdpp.fixture~.~log/${object.name}`;
      const bytes = readFileSync(
        join(folder, `object-${encodeURIComponent(key)}`),
      );
      expect(bytes.length).toBe(object.bytes);
      expect(`0x${createHash("sha256").update(bytes).digest("hex")}`).toBe(
        object.sha256,
      );
    }
  },
  35_000,
);
