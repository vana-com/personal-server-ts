import { expect, it } from "vitest";
import { linux } from "./system.js";

it("bounds both command streams and the execution time", async () => {
  for (const stream of ["stdout", "stderr"]) {
    await expect(
      linux.run(process.execPath, [
        "-e",
        `process.${stream}.write('x'.repeat(300000))`,
      ]),
    ).rejects.toThrow();
  }
  await expect(
    linux.run(process.execPath, ["-e", "setTimeout(()=>{},500)"], {
      timeout: 50,
    }),
  ).rejects.toThrow();
});
