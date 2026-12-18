/** `node launcher.mjs /etc/front-door/launcher.json`, under systemd. */

import { join } from "node:path";
import { readConfig } from "./config.js";
import { createControlServer } from "./control.js";
import { createLauncher } from "./launcher.js";
import { logToStdout as log } from "./log.js";
import { CONTROL_PORT, FRONT_PLACE, gatewayAddress } from "./network.js";
import { UnverifiedGuest } from "./runtime.js";
import { linux } from "./system.js";

/** Open requests may take this long to finish when the host is told to stop. */
const DRAIN_MS = 60_000;

async function main(configPath: string | undefined, ...args: string[]) {
  if (
    !configPath ||
    (args.length && (args.length !== 1 || args[0] !== "--initialize-era"))
  )
    throw new Error("usage: launcher.mjs CONFIG [--initialize-era]");
  const config = await readConfig(configPath);
  const launcher = createLauncher(config, {
    system: linux,
    log,
  });
  const control = createControlServer(launcher, log);
  launcher.onFrontGone(() => control.dropConnections());

  if (args[0] === "--initialize-era") {
    const cancel = () => void launcher.close().catch(fatal);
    process.on("SIGTERM", cancel);
    process.on("SIGINT", cancel);
    try {
      await launcher.initializeEra(async () => {
        await control.listen(CONTROL_PORT, gatewayAddress(FRONT_PLACE));
      });
    } finally {
      await control.close();
    }
    return;
  }

  let stopping = false;
  const stop = () => {
    // A second signal does not wait for anybody.
    const done = stopping ? launcher.close() : launcher.drain(DRAIN_MS);
    stopping = true;
    void done.then(() => control.close()).then(() => process.exit(0), fatal);
  };
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);

  try {
    await launcher.open(async () => {
      await control.listen(
        CONTROL_PORT,
        gatewayAddress(FRONT_PLACE),
        join(config.runDir, "csr.sock"),
      );
    });
  } catch (error) {
    if (stopping) return;
    await launcher.close().catch(() => undefined);
    throw error;
  }
}

/** systemd then kills what is left and starts the launcher again. */
function exit(detail: "startup" | "runtime" | "guest-executable-unverified") {
  log({ event: "fatal", detail });
  process.exit(1);
}
function fatal() {
  exit("runtime");
}
process.on("uncaughtException", fatal);
process.on("unhandledRejection", fatal);
main(process.argv[2], ...process.argv.slice(3)).catch((error) =>
  exit(
    error instanceof UnverifiedGuest
      ? "guest-executable-unverified"
      : "startup",
  ),
);
