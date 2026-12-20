/**
 * The program of a person sandbox. Its keeper starts it before anyone needs it,
 * so all code is loaded by the time there is an assignment.
 *
 *   KEEPER_SOCKET=PATH node person.mjs [SETTINGS]
 */
import { readFileSync } from "node:fs";
import { createPersonKeeper } from "./keeper-client.js";
import { takeOverOutput } from "./log.js";
import { runPerson } from "./run.js";
import { parsePersonSettings } from "./settings.js";

const log = takeOverOutput();
const settings = parsePersonSettings(
  JSON.parse(
    readFileSync(
      process.argv[2] ?? new URL("./person-settings.json", import.meta.url),
      "utf8",
    ),
  ),
);
const socketPath = process.env.KEEPER_SOCKET;
if (!socketPath) throw new Error("KEEPER_SOCKET is missing");
const keeper = createPersonKeeper(socketPath);
const assigned = runPerson({ keeper, settings, log, fetch: globalThis.fetch });
log("ready", {
  ms: Math.round(performance.now()),
  rssMb: Math.round(process.memoryUsage.rss() / 2 ** 20),
});
await assigned;
// Open timers and connections must not keep a finished sandbox.
process.exit(0);
