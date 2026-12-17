// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import { readFileSync, writeFileSync } from "node:fs";

/** The fixture only drives the Account pushed-request intake when it opens the page. */
export function vanaPics(config, env) {
  const { pics } = config;
  const page = Boolean(
    env.PDPP_VANA_ACCOUNT_URL &&
    env.PDPP_VANA_ACCOUNT_SESSION &&
    env.PDPP_VANA_OWNER_KEY &&
    env.PDPP_VANA_ACCOUNT_CHECKOUT &&
    env.PDPP_VANA_PAGE !== "off",
  );
  return {
    ...pics,
    separateAccountService: Boolean(env.PDPP_VANA_ACCOUNT_URL && env.PDPP_VANA_ACCOUNT_SESSION),
    items: pics.items.map((entry) => entry.item === "par" && !page
      ? { ...entry, answer: false }
      : entry),
  };
}

export function writeVanaPics(configPath, outputPath, env = process.env) {
  const config = JSON.parse(readFileSync(configPath, "utf8"));
  // JSON is valid YAML. Write only the worksheet; no target configuration or environment values are copied.
  writeFileSync(outputPath, JSON.stringify(vanaPics(config, env), null, 2) + "\n", { flag: "wx" });
}
