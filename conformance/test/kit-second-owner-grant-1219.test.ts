// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// AS-47: the kit declares the second owner's session in the launcher environment.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const read = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

test("declares the second owner's session credential in pages launcher envNames", () => {
  const pages = JSON.parse(read("../v3/parts/pages.json")) as {
    launcher: { envNames: string[] };
    identities: { secondOwner: { pageSession: { credential: string } } };
  };
  assert.equal(pages.identities.secondOwner.pageSession.credential, "${SECOND_OWNER_SESSION}");
  assert.ok(pages.launcher.envNames.includes("SECOND_OWNER_SESSION"));
});
