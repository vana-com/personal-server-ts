// Builds the one generated file the unit tests cannot start without: lite's
// `#pdpp-sqlite` import resolves to packages/lite/dist/pdpp-sqlite.bundle.js.
// Without it every PS Lite PDPP request fails with 503 "PDPP state is
// unavailable". It takes about 30 ms, so it is rebuilt when missing.
import { existsSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

export default function setup() {
  const lite = fileURLToPath(new URL("../packages/lite/", import.meta.url));
  if (existsSync(`${lite}dist/pdpp-sqlite.bundle.js`)) return;
  execFileSync("npm", ["run", "build:pdpp-sqlite"], {
    cwd: lite,
    stdio: "inherit",
  });
}
