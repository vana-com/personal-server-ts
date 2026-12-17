/** `node launcher.mjs /etc/front-door/launcher.json`, under systemd. */

import { readConfig } from "./config.js";
import { createControlServer } from "./control.js";
import { createLauncher } from "./launcher.js";
import { logToStdout as log } from "./log.js";
import { CONTROL_PORT, FRONT_PLACE, gatewayAddress } from "./network.js";
import { linux } from "./system.js";

/** Open requests may take this long to finish when the host is told to stop. */
const DRAIN_MS = 60_000;

async function main(configPath: string | undefined) {
  if (!configPath) throw new Error("usage: launcher.mjs CONFIG");
  const launcher = createLauncher(await readConfig(configPath), {
    system: linux,
    log,
  });
  const control = createControlServer(launcher, log);
  launcher.onFrontGone(() => control.dropConnections());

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
      await control.listen(CONTROL_PORT, gatewayAddress(FRONT_PLACE));
    });
  } catch (error) {
    await launcher.close().catch(() => undefined);
    throw error;
  }
}

/** systemd then kills what is left and starts the launcher again. */
function exit(detail: string) {
  log({ event: "fatal", detail });
  process.exit(1);
}
function fatal(error: unknown) {
  // Where, not what: a message could quote something it was given.
  const [name, ...frames] = (
    error instanceof Error && error.stack ? error.stack : "unknown"
  ).split("\n    at ");
  exit([name!.split(":")[0], ...frames.slice(0, 3)].join(" at "));
}
process.on("uncaughtException", fatal);
process.on("unhandledRejection", fatal);
// Before the front door runs there is nobody to name, and the text helps.
main(process.argv[2]).catch((error: unknown) =>
  exit(error instanceof Error ? error.message : "unknown"),
);
