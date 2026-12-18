import { spawn } from "node:child_process";
import { once } from "node:events";
import { expect, it } from "vitest";

// Use a separate process so the test can close the launcher's real stderr.
// Record uncaught errors instead of exiting mid-test and orphaning a guest.
const launch = `
  import { errorMonitor } from "node:events";
  import { createTestHost } from "./launcher.test-utils.ts";
  let errors = 0, uncaught = 0;
  process.stderr.on(errorMonitor, () => errors++);
  process.on("uncaughtException", () => uncaught++);
  const host = await createTestHost({startTimeoutMs: 4000}, {journal: undefined});
  try {
    await host.behave({tap2: "burst"});
    await host.launcher.open(async () => {});
    const slot = await host.launcher.start();
    const {writableNeedDrain, writableLength, writableHighWaterMark} = process.stderr;
    const result = {state:slot.state, errors, uncaught, writableNeedDrain,
      buffered: writableLength, limit: writableHighWaterMark};
    await host.cleanup();
    process.stdout.write(JSON.stringify(result), () => process.exit(0));
  } catch {
    await host.cleanup();
    process.exit(1);
  }
`;

async function launchWithReader(reader: "slow" | "disconnected") {
  const child = spawn(
    process.execPath,
    ["--import", "tsx", "--input-type=module", "-e", launch],
    {
      cwd: new URL(".", import.meta.url),
      timeout: 10000,
    },
  );
  if (reader === "disconnected") child.stderr.destroy();
  let output = "";
  child.stdout.on("data", (data) => (output += data));
  const [code] = await once(child, "close");
  expect(code).toBe(0);
  return JSON.parse(output);
}

it("keeps draining the guest after the journal reader disconnects", async () => {
  const result = await launchWithReader("disconnected");
  expect(result).toMatchObject({ state: "ready", errors: 1, uncaught: 0 });
});

it("drops guest output when the journal reader falls behind", async () => {
  const result = await launchWithReader("slow");
  expect(result).toMatchObject({
    state: "ready",
    errors: 0,
    uncaught: 0,
    writableNeedDrain: true,
  });
  // One final prefixed line may cross the stream's high water mark.
  expect(result.buffered).toBeLessThanOrEqual(result.limit + 1100);
});
