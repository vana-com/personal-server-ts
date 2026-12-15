// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Account's narrowing and erasure controls: what the kit presses and reads, and which asks stay on a route.

import assert from "node:assert/strict";
import { it } from "node:test";
import { endingSoonReader, type AffectedGrant, type AffectedReader } from "../src/vana-account-end-on-screen.ts";
import { compareNarrowing, CONTROL, eraseThroughAccount, narrowThroughAccount, pressErasure, pressNarrowing, readNarrowing } from "../src/vana-account-owner-controls.ts";
import { registerOwnerPage, unregisterOwnerPage } from "../src/vana-account-routes.ts";
import { WHY } from "../src/vana-owner-action-path.ts";
import type { OwnerPage, ScreenPage } from "../src/vana-ps-page.ts";

const SERVER = "http://127.0.0.1:18422";
const grant = (grantId: string, effect: "end" | "record", deleteStatements: readonly string[] = ["The app deletes it."]): AffectedGrant => ({ grantId, clientId: "app", sourceId: "s", effect, locked: null, deleteStatements });
const review = (all: readonly AffectedGrant[]): AffectedReader => async (query) => {
  const ids = ([] as string[]).concat(query.grant_id as string | string[]);
  return all.filter((one) => ids.includes(one.grantId));
};

interface Fake {
  readonly buttons: readonly string[];
  readonly mode: string;
  readonly after?: string;
  readonly confirmDisabled?: boolean;
  readonly statements?: readonly string[];
  readonly noNotice?: boolean;
  readonly keepLines?: readonly string[];
  readonly deleteLines?: readonly string[];
  readonly preChosen?: boolean;
}
function fakeScreen(options: Fake) {
  const clicks: string[] = [];
  const present = new Set<string>(["pdpp-grants-show-s", ...options.buttons]);
  const chosen = new Set<string>();
  let opened = "";
  const modeOf = () => (options.mode !== "auto" ? options.mode : opened.startsWith("pdpp-grant-advance-") ? "advance" : opened.startsWith("pdpp-grant-erase-") ? "erasure" : opened.startsWith("pdpp-grant-narrow-") ? "narrowing" : options.mode);
  const screen: ScreenPage = {
    url: "x",
    attr: async (id, name) => (id === "pdpp-end-grants-dialog" && name === "data-mode" ? modeOf() : id === "pdpp-end-grants-confirm" && name === "disabled" ? (options.confirmDisabled ? "" : null) : null),
    bodyText: async () => "",
    checked: async (id) => (id.startsWith("disposition-") ? chosen.has(id) || (options.preChosen === true && id.startsWith("disposition-keep")) : null),
    click: async (id) => {
      clicks.push(id);
      if (options.buttons.includes(id)) {
        present.add("pdpp-end-grants-dialog");
        opened = id;
      }
      if (id === CONTROL.id.narrowContinue) present.add("pdpp-end-grants-list");
      if (id.startsWith("disposition-")) chosen.add(id);
      if (id === "pdpp-end-grants-confirm" && options.after) present.add(options.after);
      if (id === "pdpp-end-grants-confirm" && options.after === "pdpp-end-grants-complete") {
        present.add(CONTROL.id.narrowDone);
        present.add(CONTROL.id.narrowNext);
      }
    },
    count: async (id) => (present.has(id) ? 1 : 0),
    fill: async () => undefined,
    lines: async (id) => (id.startsWith("pdpp-erase-statements-") ? (options.statements ?? null) : id.startsWith("disposition-keep-statements") ? (options.keepLines ?? ["keep it"]) : id.startsWith("disposition-delete-statements") ? (options.deleteLines ?? ["delete it"]) : null),
    prefixed: async () => [],
    text: async (id) => (id === "pdpp-narrow-explain" ? "Account ends this access." : id === "pdpp-narrow-notice" ? "No access until it asks." : id.startsWith("pdpp-erase-notice-") ? (options.noNotice ? null : "Only asks.") : id === "pdpp-end-grants-dialog" ? "dialog" : null),
    waitFor: async (id) => present.has(id) || id === "pdpp-grants-list-s",
  };
  return { screen, clicks };
}

it("readNarrowing reads both steps and cancels; compareNarrowing needs the statements to match the server's, word for word", async () => {
  const fake = fakeScreen({ buttons: [CONTROL.id.narrow("g")], mode: "narrowing" });
  const shown = await readNarrowing(fake.screen, "s", "g");
  assert.equal(shown.opened, true);
  assert.equal(shown.explain, "Account ends this access.");
  assert.equal(shown.notice, "No access until it asks.");
  assert.deepEqual(fake.clicks.slice(-3), [CONTROL.id.narrow("g"), CONTROL.id.narrowContinue, "pdpp-end-grants-cancel"]);
  const served = { grants: [{ grant_id: "g", options: { keep: { surviving_use: "keep it" }, delete: { statements: ["delete it"] } } }] };
  assert.deepEqual(compareNarrowing(shown, served, "g"), []);
  const extra = { grants: [{ grant_id: "g", options: { keep: { surviving_use: "keep it" }, delete: { statements: ["delete it", "and more"] } } }] };
  assert.match(compareNarrowing(shown, extra, "g").join(), /delete statements shown are/);
  const pre = await readNarrowing(fakeScreen({ buttons: [CONTROL.id.narrow("g")], mode: "narrowing", preChosen: true }).screen, "s", "g");
  assert.match(compareNarrowing(pre, served, "g").join(), /choice already made/);
});

it("a screen with no such button opens nothing; a dialog in another mode is a finding", async () => {
  const none = fakeScreen({ buttons: [], mode: "narrowing" });
  assert.equal((await readNarrowing(none.screen, "s", "g")).opened, false);
  assert.equal(await pressNarrowing(none.screen, "s", "g", "keep"), null);
  const wrong = fakeScreen({ buttons: ["pdpp-grant-narrow-g"], mode: "end" });
  await assert.rejects(() => readNarrowing(wrong.screen, "s", "g"), /opened a dialog in mode "end", not "narrowing"/);
});

it("pressNarrowing continues, chooses, confirms and reads the completed state", async () => {
  const fake = fakeScreen({ buttons: [CONTROL.id.narrow("g")], mode: "narrowing", after: "pdpp-end-grants-complete" });
  const done = await pressNarrowing(fake.screen, "s", "g", "delete");
  assert.deepEqual([done?.outcome, done?.status], ["complete", 200]);
  assert.deepEqual(fake.clicks.slice(-4), [CONTROL.id.narrow("g"), CONTROL.id.narrowContinue, "disposition-delete-g", "pdpp-end-grants-confirm"]);
  const refused = fakeScreen({ buttons: [CONTROL.id.narrow("g")], mode: "narrowing", after: "pdpp-end-grants-error" });
  await assert.rejects(() => pressNarrowing(refused.screen, "s", "g", "keep"), /showed "refused"/);
});

it("pressErasure checks the statements against the server's, needs confirm enabled at once, and presses it", async () => {
  const fake = fakeScreen({ buttons: [CONTROL.id.erase("g")], mode: "erasure", after: "pdpp-end-grants-complete", statements: ["The app deletes it."] });
  const done = await pressErasure(fake.screen, "s", "g", "erase", ["The app deletes it."]);
  assert.equal(done?.status, 200);
  assert.ok(fake.clicks.includes("pdpp-end-grants-confirm"));
  const different = fakeScreen({ buttons: [CONTROL.id.erase("g")], mode: "erasure", after: "pdpp-end-grants-complete", statements: ["Other words."] });
  await assert.rejects(() => pressErasure(different.screen, "s", "g", "erase", ["The app deletes it."]), /erasure dialog states/);
  const disabled = fakeScreen({ buttons: [CONTROL.id.advance("g")], mode: "advance", after: "pdpp-end-grants-complete", statements: ["The app deletes it."], confirmDisabled: true });
  await assert.rejects(() => pressErasure(disabled.screen, "s", "g", "advance", ["The app deletes it."]), /kept its confirm control disabled/);
  const noNotice = fakeScreen({ buttons: [CONTROL.id.advance("g")], mode: "advance", after: "pdpp-end-grants-complete", statements: ["The app deletes it."], noNotice: true });
  await assert.rejects(() => pressErasure(noNotice.screen, "s", "g", "advance", ["The app deletes it."]), /showed no notice line/);
});

it("erase and narrow press their controls on the page, and every other ask stays on a labelled route", async () => {
  const before = process.env.PDPP_VANA_ENTRY;
  process.env.PDPP_VANA_ENTRY = "account";
  const fake = fakeScreen({ buttons: [CONTROL.id.erase("old"), CONTROL.id.advance("act"), CONTROL.id.narrow("act")], mode: "auto", after: "pdpp-end-grants-complete", statements: ["The app deletes it."] });
  registerOwnerPage({ personalServerOrigin: SERVER, readScreen: async (_path: string, read: (screen: ScreenPage) => Promise<unknown>) => await read(fake.screen) } as unknown as OwnerPage);
  const deps = { baseUrl: SERVER, sourceId: "s", affected: review([grant("old", "record"), grant("act", "end")]), timed: () => false };
  try {
    const ended = await eraseThroughAccount(deps, "old", "now", "t");
    assert.ok("screen" in ended);
    assert.equal(ended.grantState, "ended");
    // An active grant erased now ends with a reason no Account control gives; an ended grant has nothing to advance.
    assert.deepEqual(await eraseThroughAccount(deps, "act", "now", "t"), { route: WHY.noControl, grantState: "active" });
    assert.deepEqual(await eraseThroughAccount(deps, "old", "at-end", "t"), { route: WHY.noControl, grantState: "ended" });
    assert.deepEqual(await eraseThroughAccount(deps, "zzz", "now", "t"), { route: WHY.unlisted, grantState: "unlisted" });
    assert.deepEqual(await eraseThroughAccount({ ...deps, timed: () => true }, "old", "now", "t"), { route: WHY.timed, grantState: "ended" });
    const advanced = await eraseThroughAccount(deps, "act", "at-end", "t");
    assert.ok("screen" in advanced);
    assert.deepEqual(await narrowThroughAccount(deps, "act", "maybe", "t"), { route: WHY.choiceProbe });
    assert.deepEqual(await narrowThroughAccount({ ...deps, timed: () => true }, "act", "keep", "t"), { route: WHY.timed });
  } finally {
    unregisterOwnerPage(SERVER);
    if (before === undefined) delete process.env.PDPP_VANA_ENTRY;
    else process.env.PDPP_VANA_ENTRY = before;
  }
});

it("a grant that ends by itself within what the screen takes stays on its route (labelled timed), and a long one does not", async () => {
  const now = Date.UTC(2026, 11, 15, 2, 0, 0);
  const soon = endingSoonReader(async () => ({ status: 200, json: { grants: [{ grant_id: "short", expires_at: new Date(now + 10_000).toISOString() }, { grant_id: "long", expires_at: new Date(now + 3_600_000).toISOString() }, { grant_id: "none" }] } }), () => now);
  assert.equal(await soon(["short"]), true);
  assert.equal(await soon(["long", "none"]), false);
  assert.equal(await soon(["long", "short"]), true);
  assert.equal(await endingSoonReader(async () => ({ status: 503, json: undefined }), () => now)(["short"]), false);
  const before = process.env.PDPP_VANA_ENTRY;
  process.env.PDPP_VANA_ENTRY = "account";
  const fake = fakeScreen({ buttons: [CONTROL.id.advance("act")], mode: "auto", after: "pdpp-end-grants-complete", statements: ["The app deletes it."] });
  registerOwnerPage({ personalServerOrigin: SERVER, readScreen: async (_path: string, read: (screen: ScreenPage) => Promise<unknown>) => await read(fake.screen) } as unknown as OwnerPage);
  try {
    const deps = { baseUrl: SERVER, sourceId: "s", affected: review([grant("act", "end")]), timed: () => false, endsSoon: async () => true };
    assert.deepEqual(await eraseThroughAccount(deps, "act", "at-end", "t"), { route: WHY.timed, grantState: "active" });
    assert.deepEqual(await narrowThroughAccount(deps, "act", "keep", "t"), { route: WHY.timed });
    assert.equal(fake.clicks.length, 0, "nothing was pressed");
  } finally {
    unregisterOwnerPage(SERVER);
    if (before === undefined) delete process.env.PDPP_VANA_ENTRY;
    else process.env.PDPP_VANA_ENTRY = before;
  }
});
