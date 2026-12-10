// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from "node:fs";
import { parseProseReadings, type ProseReadings } from "@pdpp/conformance-suite";

/**
 * A reader's verdicts on the product's published prose, from a JSON file: `{ "<reading name>": { reader, proseDigest,
 * findings } }`. The file is an input the person running the check supplies; nothing here writes it or judges it. A
 * missing or unreadable file means no readings, and the cases that need one stay not run.
 */
export function loadProseReadings(path: string | undefined): ProseReadings | undefined {
  if (!path) {
    return undefined;
  }
  try {
    return parseProseReadings(JSON.parse(readFileSync(path, "utf8")));
  } catch {
    return undefined;
  }
}
