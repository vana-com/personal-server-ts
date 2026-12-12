// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { ownerEndedGrant } from "../src/vana-ps-families.ts";
import type { AppsGrantEntry } from "../src/vana-ps-page.ts";

const html = '<li data-testid="pdpp-grant-g1">Access expired</li>';
const pageWith = (entry: AppsGrantEntry | null) => ({ readAppsGrant: () => Promise.resolve(entry) });

test("an /apps entry whose rendered server answer was not seen gives no view, so 7.15-4 reads Not run", async () => {
  const entry: AppsGrantEntry = { html, choiceControl: true, dispositionShown: "Choose keep or delete" };
  assert.equal(await ownerEndedGrant(pageWith(entry), "src")("g1"), null);
});

test("an /apps entry with its rendered server answer is judged against that answer", async () => {
  const listed = { lifecycle: { read_state: "expired", disposition: "offered", held_data_may_remain: true } };
  const entry: AppsGrantEntry = { html, choiceControl: true, dispositionShown: "Choose keep or delete", listed };
  const view = await ownerEndedGrant(pageWith(entry), "src")("g1");
  assert.deepEqual(view?.server, { readState: "expired", disposition: "offered", heldDataMayRemain: true });
  assert.equal(view?.choiceControl, true);
});

test("no /apps entry for the grant gives no view", async () => {
  assert.equal(await ownerEndedGrant(pageWith(null), "src")("g1"), null);
});
