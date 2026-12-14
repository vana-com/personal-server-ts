// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { PdppResponse } from "@pdpp/conformance-suite";
import {
  type DecommissionPage,
  type DecommissionPageRow,
  compareDecommissionScreen,
  readDecommissionPage,
} from "../src/vana-account-screens.ts";
import type { ScreenPage } from "../src/vana-ps-page.ts";
import { vanaOwnerHistory } from "../src/vana-w5-hist.ts";
import { stoppedWith } from "./stops.ts";

const options = {
  keep: { surviving_use: "Keep use.", retention_limit: "Keep limit." },
  delete: { statements: ["Delete one.", "Delete two."] },
};
const served = {
  confirmed_at: "2026-12-01T10:00:00.000Z",
  grants: [
    { grant_id: "g1", stage: "offered", options, preselected: null },
    { grant_id: "g2", stage: "recorded", disposition: "keep", options, preselected: null },
    {
      grant_id: "g3",
      stage: "sent",
      disposition: "delete",
      warning: "Sent, no receipt.",
      options,
      preselected: null,
    },
    { grant_id: "g4", stage: "receipt_reported", disposition: "delete", options, preselected: null },
  ],
};
const rowOf = (extra: Partial<DecommissionPageRow>): DecommissionPageRow => ({
  stage: null,
  disposition: "You have not chosen yet whether the app keeps or deletes this data.",
  warning: null,
  options: null,
  chooseOffered: false,
  ...extra,
});
const shown = (): DecommissionPage => ({
  confirmed: "Decommission confirmed 2026-12-01.",
  rows: new Map([
    ["g1", rowOf({ stage: "Stage: offered", options: "Keep use.Keep limit.Delete one.Delete two.", chooseOffered: true })],
    ["g2", rowOf({ stage: "Stage: recorded", disposition: "You chose: the app may keep this data." })],
    ["g3", rowOf({ stage: "Stage: sent", disposition: "You chose: the app must delete this data.", warning: "Sent, no receipt." })],
    ["g4", rowOf({ stage: "Stage: receipt reported", disposition: "You chose: the app must delete this data." })],
  ]),
});

describe("the decommission review against what the server holds", () => {
  it("accepts a page that shows every grant, stage, choice, warning and offered choice", () => {
    assert.deepEqual(compareDecommissionScreen(shown(), served), []);
  });

  it("names a stage, a warning, a missing row and a missing way to choose", () => {
    const page = shown();
    const rows = new Map(page.rows);
    rows.set("g3", rowOf({ stage: "Stage: recorded", disposition: "You chose: the app must delete this data." }));
    rows.delete("g4");
    rows.set("g1", { ...(rows.get("g1") as DecommissionPageRow), chooseOffered: false });
    const found = compareDecommissionScreen({ ...page, rows }, served).join("\n");
    assert.match(found, /grant g3: .*"Stage: recorded".*"Stage: sent"/u);
    assert.match(found, /grant g3: the page warns null/u);
    assert.match(found, /no row for grant g4/u);
    assert.match(found, /grant g1: the page offers no way to choose/u);
  });

  it("names a grant the page shows and the server does not hold, and a wrong confirmation", () => {
    const page = shown();
    const rows = new Map(page.rows).set("g9", rowOf({ stage: "Stage: sent" }));
    const found = compareDecommissionScreen({ confirmed: null, rows }, served).join("\n");
    assert.match(found, /grant g9, which the server does not hold/u);
    assert.match(found, /the confirmation/u);
  });
});

/** A screen that answers from a table, and records what was clicked. */
function fakeScreen(table: Record<string, string | null>, ids: string[]): ScreenPage & { clicks: string[] } {
  const clicks: string[] = [];
  return {
    clicks,
    url: "https://account.example/apps",
    bodyText: async () => "",
    checked: async (id) => (id.startsWith("disposition-") ? false : null),
    click: async (id) => void clicks.push(id),
    count: async (id) => (table[id] === undefined ? 0 : 1),
    fill: async () => undefined,
    lines: async () => null,
    prefixed: async () => ids.map((id) => ({ id: `pdpp-decommission-grant-${id}`, text: "" })),
    text: async (id) => table[id] ?? null,
    waitFor: async (id) => id in table || id === "pdpp-end-grants-list",
  };
}

describe("reading the decommission review on Account's screen", () => {
  const table: Record<string, string | null> = {
    "pdpp-grants-source-ynab": "",
    "pdpp-grants-list-ynab": "",
    "pdpp-decommission-review-ynab": "review text",
    "pdpp-decommission-stage-g1": "Stage: offered",
    "pdpp-decommission-disposition-g1": "You have not chosen yet whether the app keeps or deletes this data.",
    "pdpp-decommission-options-g1": "Keep use.",
    "pdpp-decommission-choose-g1": "Choose keep or delete…",
  };

  it("opens the grants, the review and each offered choice, and closes the choice", async () => {
    const screen = fakeScreen(table, ["g1"]);
    const read = await readDecommissionPage(screen, "ynab");
    assert.deepEqual(screen.clicks, [
      "pdpp-grants-show-ynab",
      "pdpp-decommission-show-ynab",
      "pdpp-decommission-choose-g1",
      "pdpp-end-grants-cancel",
    ]);
    assert.equal(read.page.rows.get("g1")?.stage, "Stage: offered");
    assert.equal(read.page.rows.get("g1")?.chooseOffered, true);
    assert.deepEqual(read.differences, []);
  });

  it("stops as not run when the page shows no review", async () => {
    const { "pdpp-decommission-review-ynab": _gone, ...without } = table;
    await assert.rejects(
      async () => await readDecommissionPage(fakeScreen(without, ["g1"]), "ynab"),
      stoppedWith("control:account-screen.decommission")
    );
  });

  it("reports a choice that opens with an option already selected", async () => {
    const screen = fakeScreen(table, ["g1"]);
    screen.checked = async (id) => id === "disposition-keep-g1";
    const read = await readDecommissionPage(screen, "ynab");
    assert.match(read.differences.join(), /opens with keep selected/u);
  });
});

describe("the decommission display in the owner history", () => {
  const base = {
    baseUrl: "https://ps.example",
    stream: "notes",
    clientId: "client",
    introspect: async () => null,
    ownerGet: async (path: string) => ({ status: 200, json: { path } }) as unknown as PdppResponse,
    ownerPost: async () => {
      throw new Error("no owner post in this test");
    },
  };

  it("reads the server's route by default, and Account's reply, bound to Account's route, in an Account run", async () => {
    const direct = vanaOwnerHistory(base);
    assert.deepEqual((await direct.view("decommission")).json, { path: "/pdpp/v1/owner/decommission" });
    assert.equal(direct.captures?.endpoints?.decommission, "https://ps.example/pdpp/v1/owner/decommission");
    const account = vanaOwnerHistory({
      ...base,
      accountDecommission: {
        url: "https://account.example/api/pdpp-grants/decommission",
        read: async () => ({ status: 200, json: { from: "account" } }) as unknown as PdppResponse,
      },
    });
    assert.deepEqual((await account.view("decommission")).json, { from: "account" });
    assert.equal(account.captures?.endpoints?.decommission, "https://account.example/api/pdpp-grants/decommission");
    const declared = account.captures?.ownerLifecycleView?.map(({ url }) => url) ?? [];
    assert.ok(declared.includes("https://account.example/api/pdpp-grants/decommission"));
    assert.ok(!declared.includes("https://ps.example/pdpp/v1/owner/decommission"));
  });
});
