import { readFileSync } from "node:fs";
import { createFrontKeeper } from "../person/keeper-client.js";
import { parsePersonSettings } from "../person/settings.js";
import { createHostClient } from "./host-client.js";
import { createReport, silenceConsole } from "./report.js";
import { runFrontDoor } from "./https.js";

const report = createReport();
silenceConsole(report);
try {
  const socket = process.env.KEEPER_SOCKET;
  const control = process.env.HOST_CONTROL_URL;
  const path = process.argv[2];
  if (!path || !socket || !control) throw new Error("Missing guest settings");
  const settings = JSON.parse(readFileSync(path, "utf8"));
  const {
    gateway: { url: gatewayUrl, ...gatewayConfig },
    storageUrl,
  } = parsePersonSettings(settings);
  await runFrontDoor(
    { ...settings, gatewayUrl, gatewayConfig, storageUrl },
    {
      report,
      keeper: createFrontKeeper(socket),
      host: createHostClient(control),
    },
    settings.testRoot ? [settings.testRoot] : undefined,
  );
} catch {
  report("fatal");
  process.exit(1);
}
