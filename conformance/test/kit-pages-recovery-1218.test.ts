// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// A lifecycle recovery request opens the Account app's recovery review (`pdpp-recovery`), not the data-access review.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const pages = JSON.parse(readFileSync(new URL("../v3/parts/pages.json", import.meta.url), "utf8")) as {
  pages: { task: string; commands: unknown[][] }[];
};

test("the show task also recognises the recovery review, so a recovery request's owner review is read", () => {
  const show = pages.pages.find(({ task }) => task === "show");
  const wait = show?.commands.find(([command]) => command === "wait");
  assert.match(String(wait?.[2]), /data-testid="pdpp-recovery"/u);
  assert.match(String(wait?.[2]), /data-testid="pdpp-consent-review"/u);
});
