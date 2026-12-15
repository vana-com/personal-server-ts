// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Target module for a run started from conformance/v3 (`pdpp-conformance run --product conformance/v3 --executor suite
// --target conformance/src/vana-run-context.ts`). Interim, until the suite writes the launcher's env file (its trunk
// step 4) and builds the target from the kit's files: the suite hands this module only PDPP_RUN_CONTEXT, so it reads
// the boot's PDPP_VANA_* values that v3/launch `up` wrote to $VANA_RUN_BRIDGE/<HTTP port>.json, puts them in the
// environment, and builds the same target conformance/run.sh runs.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { TargetAdapter } from "@pdpp/conformance-suite";
import vanaPersonalServer from "./vana-personal-server.ts";

/** The boot's values for the instance the run context names. Values already in the environment win. */
export function bootValuesFromRunContext(env: NodeJS.ProcessEnv): Record<string, string> {
  const contextFile = env.PDPP_RUN_CONTEXT;
  const bridge = env.VANA_RUN_BRIDGE;
  if (!(contextFile && bridge)) {
    throw new Error("vana-run-context: PDPP_RUN_CONTEXT and VANA_RUN_BRIDGE are both needed (pass the bridge with --pass-env)");
  }
  const context = JSON.parse(readFileSync(contextFile, "utf8")) as { values?: Record<string, unknown> };
  // The suite writes the port as a number; a string of digits is read the same way.
  const port = String(context.values?.PDPP_PORT_HTTP ?? "");
  if (!/^\d+$/.test(port)) {
    throw new Error("vana-run-context: the run context names no HTTP listener port");
  }
  const boot = JSON.parse(readFileSync(join(bridge, `${port}.json`), "utf8")) as Record<string, unknown>;
  const values: Record<string, string> = {};
  for (const [name, value] of Object.entries(boot)) {
    if (name.startsWith("PDPP_VANA_") && typeof value === "string" && env[name] === undefined) {
      values[name] = value;
    }
  }
  return values;
}

export default function vanaRunContextTarget(): TargetAdapter {
  Object.assign(process.env, bootValuesFromRunContext(process.env));
  return vanaPersonalServer();
}
