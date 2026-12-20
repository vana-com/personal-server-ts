import { readFileSync } from "node:fs";
import { createFrontKeeper } from "../person/keeper-client.js";
import { parseFrontSettings } from "./settings.js";
import { createHostClient } from "./host-client.js";
import { createReport, silenceConsole } from "./report.js";
import { initializeFrontEra } from "./initialize-era.js";
import { runFrontDoor } from "./https.js";

const report = createReport();
silenceConsole(report);
try {
  const socket = process.env.KEEPER_SOCKET;
  const control = process.env.HOST_CONTROL_URL;
  const path = process.argv[2];
  if (!path || !socket || !control) throw new Error("Missing guest settings");
  const settings = JSON.parse(readFileSync(path, "utf8"));
  const front = parseFrontSettings(settings);
  const keeper = createFrontKeeper(socket);
  const ports = { report, keeper, host: createHostClient(control) };
  // Only the measured keeper command can select this mode.
  if (process.argv.length === 4 && process.argv[3] === "--initialize-era") {
    try {
      await initializeFrontEra(front, ports);
    } finally {
      keeper.close();
    }
  } else if (process.argv.length === 3) {
    await runFrontDoor(
      front,
      ports,
      settings.testRoot ? [settings.testRoot] : undefined,
    );
  } else throw new Error("Unexpected front command");
} catch {
  report("fatal");
  process.exit(1);
}
