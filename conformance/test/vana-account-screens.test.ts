// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { PdppResponse } from "@pdpp/conformance-suite";
import {
  type DecommissionPage,
  type DecommissionPageRow,
  compareDecommissionScreen,
  openGrantsList,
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
  disposition: null,
  warning: null,
  warningShown: false,
  options: null,
  chooseOffered: false,
  ...extra,
});
const shown = (): DecommissionPage => ({
  confirmed: "Confirmed Dec 1, 2026.",
  rows: new Map([
    ["g1", rowOf({ stage: "offered", options: "Keep use.Keep limit.Delete one.Delete two.Other words.", chooseOffered: true })],
    ["g2", rowOf({ stage: "recorded", disposition: "keep" })],
    ["g3", rowOf({ stage: "sent", disposition: "delete", warning: "Sent, no receipt.", warningShown: true })],
    ["g4", rowOf({ stage: "receipt_reported", disposition: "delete" })],
  ]),
});

describe("the decommission review against what the server holds", () => {
  it("accepts a page that shows every grant, stage, choice, warning and offered choice", () => {
    assert.deepEqual(compareDecommissionScreen(shown(), served), []);
  });

  it("names a stage, a warning, a missing row and a missing way to choose", () => {
    const page = shown();
    const rows = new Map(page.rows);
    rows.set("g3", rowOf({ stage: "recorded", disposition: "delete" }));
    rows.delete("g4");
    rows.set("g1", { ...(rows.get("g1") as DecommissionPageRow), chooseOffered: false });
    const found = compareDecommissionScreen({ ...page, rows }, served).join("\n");
    assert.match(found, /grant g3: .*"recorded".*"sent"/u);
    assert.match(found, /grant g3: the page shows no warning/u);
    assert.match(found, /no row for grant g4/u);
    assert.match(found, /grant g1: the page offers no way to choose/u);
  });

  it("names a statement the page leaves out, and accepts the confirmation in either form of a day", () => {
    const page = shown();
    const rows = new Map(page.rows).set("g1", rowOf({ stage: "offered", options: "Keep use.Delete one.", chooseOffered: true }));
    assert.match(compareDecommissionScreen({ ...page, rows }, served).join("\n"), /does not list the statement "Keep limit."/u);
    assert.deepEqual(compareDecommissionScreen({ ...page, confirmed: "Decommission confirmed 2026-12-01." }, served), []);
  });

  it("names a grant the page shows and the server does not hold, and a wrong confirmation", () => {
    const page = shown();
    const rows = new Map(page.rows).set("g9", rowOf({ stage: "sent" }));
    const found = compareDecommissionScreen({ confirmed: null, rows }, served).join("\n");
    assert.match(found, /grant g9, which the server does not hold/u);
    assert.match(found, /the confirmation/u);
  });
});

/** A screen that answers from a table, and records what was clicked. */
function fakeScreen(table: Record<string, string | null>, ids: string[], attrs: Record<string, string> = {}): ScreenPage & { clicks: string[] } {
  const clicks: string[] = [];
  let listed = false;
  return {
    clicks,
    url: "https://account.example/apps",
    bodyText: async () => "",
    attr: async (id, name) => attrs[`${id}@${name}`] ?? null,
    checked: async (id) => (id.startsWith("disposition-") ? false : null),
    click: async (id) => {
      clicks.push(id);
      if (id.startsWith("pdpp-grants-show-")) listed = true;
    },
    count: async (id) => (id.startsWith("pdpp-grants-show-") ? (listed ? 0 : 1) : id.startsWith("pdpp-grants-list-") ? (listed && table[id] !== undefined ? 1 : 0) : table[id] === undefined ? 0 : 1),
    fill: async () => undefined,
    lines: async () => null,
    prefixed: async () => ids.map((id) => ({ id: `pdpp-decommission-grant-${id}`, text: "" })),
    text: async (id) => table[id] ?? null,
    waitFor: async (id) => (id.startsWith("pdpp-grants-list-") ? listed : id in table) || id === "pdpp-end-grants-list",
  };
}

describe("reading the decommission review on Account's screen", () => {
  const table: Record<string, string | null> = {
    "pdpp-grants-source-ynab": "",
    "pdpp-grants-list-ynab": "",
    "pdpp-decommission-review-ynab": "review text",
    "pdpp-decommission-options-g1": "Keep use.",
    "pdpp-decommission-choose-g1": "Choose keep or delete…",
  };

  const attrs = { "pdpp-decommission-grant-g1@data-stage": "offered" };

  it("opens the grants, the review and each offered choice, and closes the choice", async () => {
    const screen = fakeScreen(table, ["g1"], attrs);
    const read = await readDecommissionPage(screen, "ynab");
    assert.deepEqual(screen.clicks, [
      "pdpp-grants-show-ynab",
      "pdpp-decommission-show-ynab",
      "pdpp-decommission-choose-g1",
      "pdpp-end-grants-cancel",
    ]);
    assert.equal(read.page.rows.get("g1")?.stage, "offered");
    assert.equal(read.page.rows.get("g1")?.disposition, null);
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
    const screen = fakeScreen(table, ["g1"], attrs);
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

describe("opening the grants list for a source Account does not list yet", () => {
  /** Account's first page: the add-source field shows with the list. The row shows once a submit after `hydratedAfter` presses. */
  function addable(hydratedAfter: number) {
    const waits: [string, number][] = [];
    let submits = 0;
    let added = false;
    const base = fakeScreen({ "pdpp-grants-add-source": "", "pdpp-grants-list-ynab": "" }, []);
    const screen: ScreenPage = {
      ...base,
      click: async (id) => {
        if (id === "pdpp-grants-add-source-submit" && ++submits > hydratedAfter) added = true;
      },
      count: async (id) => (id === "pdpp-grants-source-ynab" ? (added ? 1 : 0) : id === "pdpp-grants-add-source" || id === "pdpp-grants-show-ynab" ? 1 : 0),
      waitFor: async (id, ms) => {
        waits.push([id, ms]);
        return id === "pdpp-grants-add-source" || id === "pdpp-grants-list-ynab" || (id === "pdpp-grants-source-ynab" && added);
      },
    };
    return { screen, waits, submits: () => submits };
  }

  it("adds the source as soon as the page shows its add field, without waiting for a row that is not coming", async () => {
    const { screen, waits, submits } = addable(0);
    await openGrantsList(screen, "ynab");
    assert.equal(submits(), 1);
    assert.ok(waits.every(([id, ms]) => id !== "pdpp-grants-source-ynab" || ms <= 2_000), JSON.stringify(waits));
  });

  it("gives a page that is slow to take over longer after each press, and the same answer limit as the other waits", async () => {
    const base = fakeScreen({ "pdpp-grants-add-source": "", "pdpp-grants-list-ynab": "" }, []);
    const waits: [string, number][] = [];
    let rowWaits = 0;
    const screen: ScreenPage = {
      ...base,
      count: async (id) => (id === "pdpp-grants-list-ynab" ? 1 : 0),
      waitFor: async (id, ms) => {
        waits.push([id, ms]);
        if (id === "pdpp-grants-source-ynab") rowWaits += 1;
        return id === "pdpp-grants-add-source" || id === "pdpp-grants-list-ynab" || (id === "pdpp-grants-source-ynab" && rowWaits >= 4);
      },
    };
    await openGrantsList(screen, "ynab");
    assert.equal(waits[0]?.[1], 60_000, "the answer limit, not thirty seconds");
    const rows = waits.filter(([id]) => id === "pdpp-grants-source-ynab").map(([, ms]) => ms);
    assert.deepEqual(rows, [2_000, 4_000, 8_000, 10_000]);
  });

  it("repeats the add when a press before the page's script took over was lost", async () => {
    const { screen, submits } = addable(2);
    await openGrantsList(screen, "ynab");
    assert.equal(submits(), 3);
  });

  it("never presses add once the row exists, even when it shows after the first look", async () => {
    const base = fakeScreen({ "pdpp-grants-add-source": "", "pdpp-grants-list-ynab": "" }, []);
    let rowCounts = 0;
    const fills: string[] = [];
    const screen: ScreenPage = {
      ...base,
      fill: async (id) => void fills.push(id),
      // The row is not there for the first look, but is there at the next look (before any press): no press at all.
      count: async (id) => (id === "pdpp-grants-source-ynab" ? (++rowCounts > 1 ? 1 : 0) : id === "pdpp-grants-show-ynab" ? 1 : 0),
      waitFor: async (id) => id === "pdpp-grants-add-source" || id === "pdpp-grants-list-ynab",
    };
    await openGrantsList(screen, "ynab");
    assert.equal(fills.length, 0);
    const present = fakeScreen({ "pdpp-grants-source-ynab": "", "pdpp-grants-list-ynab": "", "pdpp-grants-add-source": "" }, []);
    const pressed: string[] = [];
    await openGrantsList({ ...present, fill: async (id) => void pressed.push(id), waitFor: async () => true }, "ynab");
    assert.deepEqual(pressed, [], "a listed source is not added again");
  });

  it("stops with a finding, and does not go on to the list, when the row has not shown within the limit", async () => {
    const base = fakeScreen({ "pdpp-grants-add-source": "", "pdpp-grants-list-ynab": "" }, []);
    const clicks: string[] = [];
    const screen: ScreenPage = {
      ...base,
      click: async (id) => void clicks.push(id),
      count: async () => 0,
      waitFor: async (id) => id === "pdpp-grants-add-source",
    };
    await assert.rejects(() => openGrantsList(screen, "ynab", 0), /did not list ynab within 0 seconds of adding it/);
    assert.ok(!clicks.includes("pdpp-grants-show-ynab"), "the list was not opened on a source the screen does not list");
    const noField: ScreenPage = { ...base, count: async () => 0, waitFor: async () => false };
    await assert.rejects(() => openGrantsList(noField, "ynab", 0), /showed neither ynab nor a field to add it/);
  });
});

describe("getting the list of a source that is not locked", () => {
  const rowAnd = (present: Record<string, string>) => {
    const clicks: string[] = [];
    const base = fakeScreen({}, []);
    const screen: ScreenPage = {
      ...base,
      click: async (id) => void clicks.push(id),
      count: async (id) => (id in present ? 1 : 0),
      text: async (id) => present[id] ?? null,
      waitFor: async (id) => id in present,
    };
    return { screen, clicks };
  };
  const source = "pdpp-grants-source-ynab";

  it("does not wait for a button the page's state does not have when the list is already there", async () => {
    const { screen, clicks } = rowAnd({ "pdpp-grants-add-source": "", [source]: "", "pdpp-grants-list-ynab": "" });
    await openGrantsList(screen, "ynab");
    assert.deepEqual(clicks, []);
  });

  it("presses Show apps when the page offers it", async () => {
    const { screen, clicks } = rowAnd({ "pdpp-grants-add-source": "", [source]: "", "pdpp-grants-show-ynab": "", "pdpp-grants-list-ynab-later": "" });
    await assert.rejects(() => openGrantsList(screen, "ynab"), /did not list the owner's grants/);
    assert.deepEqual(clicks, ["pdpp-grants-show-ynab"]);
  });

  it("names the state the page is in when the list failed or was declined, and says what the row shows when it is neither", async () => {
    const failed = rowAnd({ "pdpp-grants-add-source": "", [source]: "", "pdpp-grants-failed-ynab": "We couldn't reach your Personal Server." });
    await assert.rejects(() => openGrantsList(failed.screen, "ynab"), /in its failed state.*couldn't reach/su);
    const neither = rowAnd({ "pdpp-grants-add-source": "", [source]: "ynab Waiting" });
    await assert.rejects(() => openGrantsList(neither.screen, "ynab", 0), /showed neither its list nor "Show apps" within 0 seconds; the source's row says: ynab Waiting/);
    assert.deepEqual(neither.clicks, []);
  });
});

describe("getting the list: what counts is what is shown", () => {
  const withVisibility = (present: Record<string, string>, shown: Record<string, boolean>) => {
    const clicks: string[] = [];
    const base = fakeScreen({}, []);
    const screen: ScreenPage = {
      ...base,
      click: async (id) => void clicks.push(id),
      count: async (id) => (id in present ? 1 : 0),
      text: async (id) => present[id] ?? null,
      visible: async (id) => id in present && shown[id] !== false,
      waitFor: async (id) => id in present && shown[id] !== false,
    };
    return { screen, clicks };
  };
  const row = "pdpp-grants-source-ynab";

  it("does not take a hidden list for the list, nor press a hidden button", async () => {
    const hiddenList = withVisibility({ "pdpp-grants-add-source": "", [row]: "", "pdpp-grants-list-ynab": "", "pdpp-grants-show-ynab": "" }, { "pdpp-grants-list-ynab": false });
    await assert.rejects(() => openGrantsList(hiddenList.screen, "ynab", 0).then(() => assert.fail("took the hidden list")), /did not list the owner's grants within 0 seconds|AssertionError/);
    assert.deepEqual(hiddenList.clicks, ["pdpp-grants-show-ynab"], "the shown button was pressed, then the hidden list was not accepted");
    const hiddenButton = withVisibility({ "pdpp-grants-add-source": "", [row]: "x", "pdpp-grants-show-ynab": "" }, { "pdpp-grants-show-ynab": false });
    await assert.rejects(() => openGrantsList(hiddenButton.screen, "ynab", 0), /showed neither its list nor "Show apps"/);
    assert.deepEqual(hiddenButton.clicks, []);
  });

  it("a failed state that is shown wins over a list that is also on the page", async () => {
    const both = withVisibility({ "pdpp-grants-add-source": "", [row]: "", "pdpp-grants-list-ynab": "", "pdpp-grants-failed-ynab": "We couldn't reach it." }, {});
    await assert.rejects(() => openGrantsList(both.screen, "ynab"), /in its failed state.*couldn't reach/su);
  });

  it("the wait after the press is the step's limit, not a fixed minute", async () => {
    const stuck = withVisibility({ "pdpp-grants-add-source": "", [row]: "", "pdpp-grants-show-ynab": "" }, {});
    const started = Date.now();
    await assert.rejects(() => openGrantsList({ ...stuck.screen, waitFor: async (id) => id === "pdpp-grants-add-source" }, "ynab", 50), /did not list the owner's grants within 0 seconds/);
    assert.ok(Date.now() - started < 5_000);
  });
});

describe("opening the grants list on a page that takes a while to take over", () => {
  /**
   * Account's grants page as a browser sees it. A press on Add before the page's script took over is a native submit: the
   * page reloads (a request for the page itself) and the script starts over, so `quiet` asks (no press in between) are what
   * it needs. After `slow` such asks the script has taken over and a press adds the row with no request.
   */
  function page(options: { slow: number; neverTakesOver?: boolean; neverLists?: boolean; reloadsEvenWhenReady?: boolean }) {
    let quietAsks = 0;
    let pressedSinceAsk = false;
    let ready = false;
    let added = false;
    let reloads = 0;
    let marks = 0;
    const started: number[] = [];
    const presses: number[] = [];
    const interactiveAsks: number[] = [];
    const base = fakeScreen({ "pdpp-grants-add-source": "", "pdpp-grants-list-ynab": "" }, []);
    const screen: ScreenPage = {
      ...base,
      mark: () => marks,
      interactive: async (_id, ms) => {
        interactiveAsks.push(ms);
        if (options.neverTakesOver) return false;
        if (pressedSinceAsk) quietAsks = 0;
        pressedSinceAsk = false;
        quietAsks += 1;
        if (quietAsks > options.slow) ready = true;
        return ready;
      },
      click: async (id) => {
        if (id !== "pdpp-grants-add-source-submit") return;
        presses.push(marks);
        pressedSinceAsk = true;
        if (!ready || options.reloadsEvenWhenReady) {
          ready = false;
          reloads += 1;
          started.push(marks++);
        } else if (!options.neverLists) added = true;
      },
      count: async (id) => (id === "pdpp-grants-source-ynab" ? (added ? 1 : 0) : id === "pdpp-grants-add-source" || id === "pdpp-grants-show-ynab" ? 1 : 0),
      observed: async (_path, filter) => (started.some((seq) => seq >= (filter?.since ?? 0)) ? ({ status: 200 } as never) : null),
      waitFor: async (id) => id === "pdpp-grants-add-source" || id === "pdpp-grants-list-ynab" || (id === "pdpp-grants-source-ynab" && added),
    };
    return { screen, presses: () => presses.length, reloads: () => reloads, asks: () => interactiveAsks };
  }

  it("does not press Add until the page is interactive, and lists the source once it is", async () => {
    const { screen, presses, reloads } = page({ slow: 3 });
    await openGrantsList(screen, "ynab");
    assert.equal(presses(), 1, "one press, made when the page was ready");
    assert.equal(reloads(), 0, "no press was lost to a reload");
  });

  it("when the page is ready at once, presses once with no extra wait", async () => {
    const { screen, presses, asks } = page({ slow: 0 });
    await openGrantsList(screen, "ynab");
    assert.equal(presses(), 1);
    assert.equal(asks().length, 1);
  });

  it("a page that reloads on every press ends in the interactive stop, with the number of reloads", async () => {
    const { screen, reloads } = page({ slow: 0, reloadsEvenWhenReady: true });
    await assert.rejects(
      () => openGrantsList(screen, "ynab", 60_000, 50),
      /Account's grants page did not become interactive in 0 seconds \(a press on Add reloaded the page \d+ times?\)/u
    );
    assert.ok(reloads() >= 1);
  });

  it("a page whose script never takes over is the interactive stop, with no press made", async () => {
    const { screen, presses } = page({ slow: 0, neverTakesOver: true });
    await assert.rejects(() => openGrantsList(screen, "ynab", 60_000, 30), /did not become interactive in 0 seconds$/u);
    assert.equal(presses(), 0);
  });

  it("an interactive page that never lists the source is the finding, not the interactive stop", async () => {
    const { screen, presses, reloads } = page({ slow: 0, neverLists: true });
    await assert.rejects(() => openGrantsList(screen, "ynab", 30), /did not list ynab within 0 seconds of adding it/u);
    assert.ok(presses() >= 1);
    assert.equal(reloads(), 0);
  });
});
