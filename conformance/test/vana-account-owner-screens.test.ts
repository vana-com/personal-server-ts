// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  type EndDialog,
  type EndDialogRow,
  type PendingScreen,
  type SecurityEndingScreen,
  SCREEN,
  compareEndDialog,
  compareSecurityEndingScreen,
  effectShown,
  instantOf,
  parseErasure,
  readEndDialog,
  readErasureScreen,
  readNoticeScreen,
  readSecurityEndingScreen,
  readPendingScreen,
  shownAsPending,
} from "../src/vana-account-owner-screens.ts";
import type { ScreenPage } from "../src/vana-ps-page.ts";

const entry = (id: string, effect: "end" | "record", extra: Record<string, unknown> = {}) => ({
  grant_id: id,
  effect,
  purpose_code: "https://pdpp.dev/purpose/personal_analytics",
  access_mode: id === "g2" ? "single_use" : "continuous",
  issued_at: "2026-12-03T10:00:00.000Z",
  options: {
    keep: { surviving_use: "Use stays within the approved purpose.", retention_limit: "Kept at most 17 days." },
    delete: { statements: ["The app must delete it.", "Not proof of deletion."] },
  },
  ...extra,
});
const served = { grants: [entry("g1", "end"), entry("g2", "record")] };

const row = (id: string, over: Partial<EndDialogRow> = {}): EndDialogRow => ({
  grantLine: `https://pdpp.dev/purpose/personal_analytics · ${id === "g2" ? "one-time access" : "ongoing access"} · approved Dec 3, 2026`,
  effect: id === "g1" ? "Access ends now." : "Access has already ended. This records your choice.",
  keepChecked: false,
  deleteChecked: false,
  keepLines: ["Use stays here.", "Up to 17 days."],
  deleteLines: ["It deletes.", "No proof."],
  locked: false,
  ...over,
});
const dialog = (rows: Record<string, EndDialogRow>): EndDialog => ({ opened: true, rows: new Map(Object.entries(rows)), text: "" });

describe("comparing the end-access choice with what the server lists", () => {
  it("accepts a screen with every grant, both choices unchosen, the statements' numbers and the effect", () => {
    assert.deepEqual(compareEndDialog(dialog({ g1: row("g1"), g2: row("g2") }), served), []);
  });

  it("does not depend on Account's sentences", () => {
    const reworded = row("g1", { effect: "This ends the app's access right away, now.", keepLines: ["Different words.", "17 days at most."] });
    assert.deepEqual(compareEndDialog(dialog({ g1: reworded, g2: row("g2") }), served), []);
  });

  it("reports a grant the screen leaves out and one the server does not list", () => {
    const found = compareEndDialog(dialog({ g1: row("g1"), g9: row("g9") }), served);
    assert.ok(found.some((line) => line.includes("lists no grant g2")));
    assert.ok(found.some((line) => line.includes("grant g9, which the server does not list")));
  });

  it("reports a choice that opens chosen, and a missing choice", () => {
    const found = compareEndDialog(dialog({ g1: row("g1", { keepChecked: true }), g2: row("g2", { deleteChecked: null }) }), served);
    assert.ok(found.some((line) => line.includes("g1") && line.includes("keep chosen")));
    assert.ok(found.some((line) => line.includes("g2") && line.includes("both keep and delete")));
  });

  it("allows delete to show on a grant the server locks to delete, and requires the lock to show", () => {
    const lockedServed = { grants: [entry("g1", "end", { disposition_locked: "delete" })] };
    assert.deepEqual(compareEndDialog(dialog({ g1: row("g1", { deleteChecked: true, locked: true }) }), lockedServed), []);
    assert.ok(compareEndDialog(dialog({ g1: row("g1") }), lockedServed).some((line) => line.includes("locks")));
  });

  it("reports an effect, statement count, number, purpose, mode or approval day that differs", () => {
    const wrong = row("g1", {
      effect: "Access has already ended.",
      keepLines: ["One statement only with 99 days."],
      grantLine: "Another purpose · one-time access · approved Dec 4, 2025",
    });
    const found = compareEndDialog(dialog({ g1: wrong }), { grants: [entry("g1", "end")] });
    for (const part of ["effect", "statements for keep", "numbers", "purpose", "access mode", "approval day"]) {
      assert.ok(found.some((line) => line.includes(part)), `${part}: ${found.join(" | ")}`);
    }
  });

  it("reports a screen that offers no way to end access", () => {
    assert.deepEqual(compareEndDialog({ opened: false, rows: new Map(), text: "" }, served), ["the screen offers no way to end access for this app"]);
  });

  it("compares only the named grants when asked, and skips the choice when it is read separately", () => {
    const open = dialog({ g1: row("g1", { keepChecked: true }), g2: row("g2") });
    assert.deepEqual(compareEndDialog(open, { grants: [entry("g1", "end")] }, ["g1"], false), []);
  });

  it("reads an effect only when exactly one of the two is named", () => {
    assert.equal(effectShown("Access ends now."), "end");
    assert.equal(effectShown("Access has already ended."), "record");
    assert.equal(effectShown("Nothing."), null);
    assert.equal(effectShown(null), null);
  });
});

/** A screen that answers from a table and records what was clicked. */
function fakeScreen(table: Record<string, string | boolean | readonly string[]>, prefixes: Record<string, readonly string[]> = {}): ScreenPage & { clicks: string[] } {
  const clicks: string[] = [];
  return {
    clicks,
    url: "https://account.example/apps",
    bodyText: async () => "",
    attr: async () => null,
    checked: async (id) => (typeof table[id] === "boolean" ? (table[id] as boolean) : null),
    click: async (id) => void clicks.push(id),
    count: async (id) => (id in table ? 1 : 0),
    fill: async () => undefined,
    lines: async (id) => (Array.isArray(table[id]) ? (table[id] as readonly string[]) : null),
    prefixed: async (prefix) => (prefixes[prefix] ?? []).map((id) => ({ id: `${prefix}${id}`, text: "" })),
    text: async (id) => (typeof table[id] === "string" ? (table[id] as string) : null),
    waitFor: async (id) => id in table,
  };
}

describe("reading the end-access choice on Account's screen", () => {
  const table = {
    "pdpp-grants-source-ynab": "",
    "pdpp-grants-list-ynab": "",
    "pdpp-grants-end-https://app.example": "End access…",
    "pdpp-end-grants-list": "",
    "pdpp-end-grants-dialog": "dialog text",
    "pdpp-end-grant-g1": "purpose · ongoing access · approved Dec 3, 2026",
    "pdpp-end-effect-g1": "Access ends now.",
    "disposition-keep-g1": false,
    "disposition-delete-g1": false,
    "disposition-keep-statements-g1": ["a", "b 17"],
    "disposition-delete-statements-g1": ["c"],
  };

  it("opens the app's End access, reads each grant's facts and closes the choice", async () => {
    const screen = fakeScreen(table, { "pdpp-end-grant-": ["g1"] });
    const read = await readEndDialog(screen, "ynab", { clientId: "https://app.example" });
    assert.deepEqual(screen.clicks, ["pdpp-grants-show-ynab", "pdpp-grants-end-https://app.example", "pdpp-end-grants-cancel"]);
    assert.equal(read.opened, true);
    const g1 = read.rows.get("g1");
    assert.equal(g1?.keepChecked, false);
    assert.deepEqual(g1?.keepLines, ["a", "b 17"]);
    assert.equal(g1?.locked, false);
  });

  it("opens a grant's own button when the app has no End access", async () => {
    const { "pdpp-grants-end-https://app.example": _gone, ...rest } = table;
    const screen = fakeScreen({ ...rest, "pdpp-grant-choose-g1": "Choose…" }, { "pdpp-end-grant-": ["g1"] });
    await readEndDialog(screen, "ynab", { clientId: "https://app.example", grantId: "g1" });
    assert.ok(screen.clicks.includes("pdpp-grant-choose-g1"));
  });

  it("reports no way to end access when neither button is on the screen", async () => {
    const { "pdpp-grants-end-https://app.example": _gone, ...rest } = table;
    const read = await readEndDialog(fakeScreen(rest), "ynab", { clientId: "https://app.example", grantId: "g1" });
    assert.equal(read.opened, false);
  });
});

describe("a security ending on Account's grants screen", () => {
  const detail = "Client declared compromised";
  const affected = { grants: [entry("g1", "record")] };
  const screenRead = (over: Partial<SecurityEndingScreen> = {}): SecurityEndingScreen => ({
    dialog: dialog({ g1: row("g1", { effect: "Access has already ended. This records your choice." }) }),
    ending: `Ended for security: ${detail}`,
    row: true,
    state: "Ended",
    ...over,
  });

  it("accepts a row that gives the operator's text and offers both choices unchosen", () => {
    assert.deepEqual(compareSecurityEndingScreen(screenRead(), "g1", detail, affected), []);
  });

  it("reports a grant with no row, no state, no reason, or a reason that is not the operator's text", () => {
    assert.deepEqual(compareSecurityEndingScreen(screenRead({ row: false }), "g1", detail, affected), ["the screen lists no row for grant g1"]);
    assert.match(compareSecurityEndingScreen(screenRead({ state: null }), "g1", detail, affected).join(), /no state/u);
    assert.match(compareSecurityEndingScreen(screenRead({ ending: null }), "g1", detail, affected).join(), /no reason for the ending/u);
    assert.match(compareSecurityEndingScreen(screenRead({ ending: "Ended" }), "g1", detail, affected).join(), /does not give the operator's text/u);
  });

  it("reports a choice that is not offered, or that opens already chosen", () => {
    const closed: EndDialog = { opened: false, rows: new Map(), text: "" };
    assert.notDeepEqual(compareSecurityEndingScreen(screenRead({ dialog: closed }), "g1", detail, affected), []);
    const chosen = dialog({ g1: row("g1", { deleteChecked: true }) });
    assert.notDeepEqual(compareSecurityEndingScreen(screenRead({ dialog: chosen }), "g1", detail, affected), []);
  });

  it("reads the row, its state and its reason, and opens the grant's own Choose button", async () => {
    const table = {
      "pdpp-grants-source-ynab": "",
      "pdpp-grants-list-ynab": "",
      "pdpp-grant-g1": "row",
      "pdpp-grant-state-g1": "Ended",
      "pdpp-grant-ending-g1": `Ended for security: ${detail}`,
      "pdpp-grant-choose-g1": "Choose…",
      "pdpp-end-grants-list": "",
      "pdpp-end-grants-dialog": "dialog text",
      "pdpp-end-grant-g1": "purpose · ongoing access · approved Dec 3, 2026",
      "pdpp-end-effect-g1": "Access has already ended.",
      "disposition-keep-g1": false,
      "disposition-delete-g1": false,
      "disposition-keep-statements-g1": ["a"],
      "disposition-delete-statements-g1": ["c"],
    };
    const screen = fakeScreen(table, { "pdpp-end-grant-": ["g1"] });
    const read = await readSecurityEndingScreen(screen, "ynab", "g1");
    assert.ok(screen.clicks.includes("pdpp-grant-choose-g1"));
    assert.equal(read.row, true);
    assert.equal(read.state, "Ended");
    assert.equal(read.ending, `Ended for security: ${detail}`);
    assert.equal(read.dialog.opened, true);
  });
});

describe("the owner's requests while the server's history is not current", () => {
  const screenOf = (statement: string | null, grants: Record<string, { mark: boolean; row: boolean }>): PendingScreen => ({ statement, grants: new Map(Object.entries(grants)) });

  it("is pending when the grant's own mark is shown", () => {
    assert.equal(shownAsPending(screenOf(null, { g1: { mark: true, row: true } }), "g1"), true);
  });

  it("is pending through the history statement when the screen has no row for the grant", () => {
    assert.equal(shownAsPending(screenOf("Your request is pending.", { g1: { mark: false, row: false } }), "g1"), true);
  });

  it("is not pending when the grant has a row without a mark, or the statement is missing or does not say pending", () => {
    assert.equal(shownAsPending(screenOf("Your request is pending.", { g1: { mark: false, row: true } }), "g1"), false);
    assert.equal(shownAsPending(screenOf(null, { g1: { mark: false, row: false } }), "g1"), false);
    assert.equal(shownAsPending(screenOf("Something else.", { g1: { mark: false, row: false } }), "g1"), false);
  });

  it("reads the mark and the row of each grant and the statement", async () => {
    const screen = fakeScreen({ "pdpp-grants-list-ynab": "", "pdpp-grants-source-ynab": "", "pdpp-grants-history-ynab": "pending text", "pdpp-grant-g1": "", "pdpp-grant-pending-g1": "" });
    const read = await readPendingScreen(screen, "ynab", ["g1", "g2"]);
    assert.deepEqual([...read.grants], [["g1", { row: true, mark: true }], ["g2", { row: false, mark: false }]]);
    assert.equal(read.statement, "pending text");
  });
});

describe("the notice on the grants screen", () => {
  it("reads each durability paragraph and the history statement", async () => {
    const screen = fakeScreen({
      "pdpp-grants-list-ynab": "",
      "pdpp-grants-source-ynab": "",
      "pdpp-grants-durability-ynab": ["one", "two"],
      "pdpp-grants-history-ynab": "pending",
    });
    assert.deepEqual(await readNoticeScreen(screen, "ynab"), { durability: ["one", "two"], pending: ["pending"] });
  });

  it("reads nothing when the screen shows neither", async () => {
    const screen = fakeScreen({ "pdpp-grants-list-ynab": "", "pdpp-grants-source-ynab": "" });
    assert.deepEqual(await readNoticeScreen(screen, "ynab"), { durability: [], pending: [] });
  });
});

describe("one grant's erasure request on the grants screen", () => {
  it("names the deepest stage, each stage's day and a deletion deadline", () => {
    const seen = parseErasure(true, ["Requested 2026-12-01", "Sent to the app 2026-12-01", "Receipt reported 2026-12-02"], "Deletion request: receipt reported for 2026-12-02 · must be deleted by 2027-01-01");
    assert.equal(seen.stage, "receipt-reported");
    assert.equal(seen.stageDays.get("receipt-reported"), "2026-12-02");
    assert.equal(seen.deletionDay, "2027-01-01");
  });

  it("reads the other design's words and days", () => {
    const seen = parseErasure(true, ["Asked Dec 1, 2026", "Sent to the app Dec 1, 2026", "App confirmed it got the request Dec 2, 2026"], "Deletion request: receipt reported for Dec 2, 2026, must be deleted by Jan 1, 2027");
    assert.equal(seen.stage, "receipt-reported");
    assert.equal(seen.stageDays.get("receipt-reported"), "2026-12-02");
    assert.equal(seen.deletionDay, "2027-01-01");
  });

  it("shows no receipt and no deadline when the request was only sent", () => {
    const seen = parseErasure(true, ["Requested 2026-12-01", "Sent to the app 2026-12-01"], "Deletion request: sent on 2026-12-01; no receipt reported");
    assert.equal(seen.stage, "sent");
    assert.equal(seen.stageDays.has("receipt-reported"), false);
    assert.equal(seen.deletionDay, null);
  });

  it("reads a grant's row, stage lines and request line off the screen", async () => {
    const screen = fakeScreen({
      "pdpp-grants-list-ynab": "",
      "pdpp-grants-source-ynab": "",
      "pdpp-grant-g1": "",
      "pdpp-grant-erasure-stages-g1": ["Requested 2026-12-01"],
      "pdpp-grant-erasure-g1": "Deletion request: requested on 2026-12-01; not yet sent",
    });
    const seen = await readErasureScreen(screen, "ynab", "g1");
    assert.deepEqual([seen.row, seen.stage, seen.deletionDay], [true, "requested", null]);
  });

  it("gives the server's instant when it is on the day the screen states, else the start of that day", () => {
    const served = Date.parse("2026-12-02T10:11:12.345Z");
    assert.equal(instantOf("2026-12-02", served), served);
    assert.equal(instantOf("2026-12-03", served), Date.parse("2026-12-03T00:00:00.000Z"));
    assert.equal(instantOf("2026-12-02", undefined), Date.parse("2026-12-02T00:00:00.000Z"));
  });

  it("keeps every word it matches in the one table", () => {
    assert.deepEqual(Object.keys(SCREEN).sort(), ["accessMode", "effect", "id", "pending", "purposeLabels", "stages"]);
  });
});
