// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Ending access on Account's screen: which control an ending goes through (or why it stays on its route), and what the
// kit presses and reads on the screen.

import assert from "node:assert/strict";
import { it } from "node:test";
import { affectedGrantsOf, answerObserved, type EndingDeps, endThroughAccount, forgetNoChoiceObservation, observeNoChoice, type AffectedGrant, type AffectedReader, ENDING_SCREEN, planEnding, pressEnding } from "../src/vana-account-end-on-screen.ts";
import { WHY } from "../src/vana-owner-action-path.ts";
import { registerOwnerPage, unregisterOwnerPage } from "../src/vana-account-routes.ts";
import type { OwnerPage, ScreenPage } from "../src/vana-ps-page.ts";

const grant = (grantId: string, effect: "end" | "record", extra: Partial<AffectedGrant> = {}): AffectedGrant => ({ grantId, clientId: "app", sourceId: "s", effect, locked: null, ...extra });

/** The server's review: the client's grants, and the named grants among them. */
const review = (all: readonly AffectedGrant[]): AffectedReader => async (query) => {
  if (query.action === "disconnect_client") return all.filter((g) => g.clientId === query.client_id);
  const ids = query.grant_id as readonly string[];
  const named = all.filter((g) => ids.includes(g.grantId));
  return named.length === ids.length ? named : null;
};
const plan = (grantIds: readonly string[], choices: Record<string, string>, all: readonly AffectedGrant[], timed = false) =>
  planEnding({ ask: { grantIds }, choices, affected: review(all), timed });

it("every active grant of the app goes through the app's End access", async () => {
  const got = await plan(["a", "b"], { a: "keep", b: "delete" }, [grant("a", "end"), grant("b", "end")]);
  assert.ok(got.screen);
  assert.deepEqual(got.control, { kind: "app", clientId: "app" });
  assert.deepEqual(got.choices, { a: "keep", b: "delete" });
  assert.equal(got.action, "end-grants");
});

it("the one active grant of an app is the app's End access, and an ended grant that needs a choice must be chosen by the case", async () => {
  const all = [grant("a", "end"), grant("old", "record")];
  const stays = await plan(["a"], { a: "keep" }, all);
  assert.deepEqual(stays, { screen: false, why: WHY.wider });
  const pressed = await plan(["a", "old"], { a: "keep", old: "delete" }, all);
  assert.ok(pressed.screen);
  assert.deepEqual(pressed.choices, { a: "keep", old: "delete" });
});

it("one grant that already ended goes through its own button", async () => {
  const got = await plan(["old"], { old: "keep" }, [grant("old", "record"), grant("a", "end")]);
  assert.ok(got.screen);
  assert.deepEqual(got.control, { kind: "ended-grant", grantId: "old" });
  assert.equal(got.action, "choose-held-data");
});

it("one active grant of an app with other active grants is pressed through its own End this access", async () => {
  const got = await plan(["a"], { a: "keep" }, [grant("a", "end"), grant("b", "end")]);
  assert.ok(got.screen);
  assert.deepEqual(got.control, { kind: "active-grant", grantId: "a" });
});

it("a choice that is missing, invalid, or for a grant the case does not end stays on the route", async () => {
  const all = [grant("a", "end"), grant("b", "end")];
  assert.deepEqual(await plan(["a", "b"], { a: "keep" }, all), { screen: false, why: WHY.choiceProbe });
  assert.deepEqual(await plan(["a", "b"], { a: "keep", b: "maybe" }, all), { screen: false, why: WHY.choiceProbe });
  assert.deepEqual(await plan(["a", "b"], { a: "keep", b: "keep", x: "keep" }, all), { screen: false, why: WHY.choiceProbe });
  assert.deepEqual(await plan(["a", "b"], {}, all), { screen: false, why: WHY.choiceProbe });
});

it("an armed fault, a grant the server does not list, and grants of two apps stay on the route", async () => {
  const all = [grant("a", "end"), grant("b", "end", { clientId: "other" })];
  assert.deepEqual(await plan(["a"], { a: "keep" }, all, true), { screen: false, why: WHY.timed });
  assert.deepEqual(await plan(["a", "zzz"], { a: "keep", zzz: "keep" }, all), { screen: false, why: WHY.unlisted });
  assert.deepEqual(await plan(["a", "b"], { a: "keep", b: "keep" }, all), { screen: false, why: WHY.wider });
});

it("a choice the server locked is the screen's and cannot be pressed differently", async () => {
  const all = [grant("a", "end", { locked: "delete" })];
  const same = await plan(["a"], { a: "delete" }, all);
  assert.ok(same.screen);
  assert.deepEqual(same.choices, {});
  assert.deepEqual(await plan(["a"], { a: "keep" }, all), { screen: false, why: WHY.choiceProbe });
});

it("an ending asked for a whole app lists every grant and needs a choice for each unlocked one", async () => {
  const all = [grant("a", "end"), grant("old", "record")];
  const got = await planEnding({ ask: { clientId: "app" }, choices: { a: "keep", old: "keep" }, affected: review(all), timed: false });
  assert.ok(got.screen);
  assert.equal(got.action, "end-app");
  assert.deepEqual([...got.rows.keys()], ["a", "old"]);
  const missing = await planEnding({ ask: { clientId: "app" }, choices: { a: "keep" }, affected: review(all), timed: false });
  assert.deepEqual(missing, { screen: false, why: WHY.choiceProbe });
});

it("affectedGrantsOf reads the review's grants", () => {
  assert.deepEqual(affectedGrantsOf({ grants: [{ grant_id: "g", client_id: "c", source_id: "src", effect: "end", disposition_locked: "delete" }, { grant_id: "h", client_id: "c", effect: "record" }] }), [
    { grantId: "g", clientId: "c", sourceId: "src", effect: "end", locked: "delete", deleteStatements: [] },
    { grantId: "h", clientId: "c", sourceId: "", effect: "record", locked: null, deleteStatements: [] },
  ]);
});

/** A screen with Account's end-access choice: the controls it has, the choices pressed, and the state shown after confirm. */
function fakeScreen(options: { rows: readonly string[]; buttons: readonly string[]; after: string; confirmDisabledAfterChoices?: boolean; chosenSticks?: boolean; disabledUntilChosen?: boolean }) {
  const clicks: string[] = [];
  const checked = new Set<string>();
  const present = new Set<string>(["pdpp-grants-source-s", ...options.buttons]);
  let open = false;
  const screen: ScreenPage = {
    url: "x",
    attr: async (id, name) => (id === ENDING_SCREEN.confirm && name === "disabled" && (options.confirmDisabledAfterChoices || (options.disabledUntilChosen && checked.size === 0)) ? "" : null),
    bodyText: async () => "",
    checked: async (id) => (id.startsWith("disposition-") ? checked.has(id) : null),
    click: async (id) => {
      clicks.push(id);
      if (options.buttons.includes(id)) open = true;
      if (id.startsWith("disposition-") && options.chosenSticks !== false) checked.add(id);
      if (id === ENDING_SCREEN.confirm) present.add(options.after);
    },
    count: async (id) => {
      if (id.startsWith("pdpp-end-grants-complete") || id.startsWith("pdpp-end-grants-pending") || id.startsWith("pdpp-end-grants-error")) return present.has(id) ? 1 : 0;
      if (id.startsWith("disposition-locked-")) return 0;
      return present.has(id) ? 1 : 0;
    },
    fill: async () => undefined,
    lines: async () => null,
    prefixed: async (prefix) => (open && prefix === "pdpp-end-grant-" ? options.rows.map((r) => ({ id: `${prefix}${r}`, text: "" })) : []),
    text: async (id) => (id === "pdpp-end-grants-dialog" ? (present.has(options.after) ? "Done." : "Choose.") : null),
    waitFor: async (id) => present.has(id) || id === "pdpp-end-grants-list" || id === "pdpp-grants-list-s",
  };
  present.add("pdpp-grants-show-s");
  return { screen, clicks };
}
const pressPlan = (rows: Record<string, AffectedGrant>, choices: Record<string, "keep" | "delete">, control: Parameters<typeof pressEnding>[2]["control"]) =>
  ({ screen: true, control, rows: new Map(Object.entries(rows)), choices, action: "end-grants" }) as const;

it("pressEnding picks a choice for each grant, presses confirm and reports what the screen showed", async () => {
  const { screen, clicks } = fakeScreen({ rows: ["a", "b"], buttons: ["pdpp-grants-end-app"], after: "pdpp-end-grants-complete" });
  const got = await pressEnding(screen, "s", pressPlan({ a: grant("a", "end"), b: grant("b", "end") }, { a: "keep", b: "delete" }, { kind: "app", clientId: "app" }));
  assert.equal(got?.outcome, "complete");
  assert.equal(got?.status, 200);
  assert.equal(got?.acknowledged, true);
  assert.ok(clicks.indexOf("disposition-keep-a") < clicks.indexOf(ENDING_SCREEN.confirm));
  assert.ok(clicks.indexOf("disposition-delete-b") < clicks.indexOf(ENDING_SCREEN.confirm));
});

it("pressEnding says 202 for pending, and returns null without pressing anything when the screen has no such control", async () => {
  const pending = fakeScreen({ rows: ["a"], buttons: ["pdpp-grants-end-app"], after: "pdpp-end-grants-pending" });
  const got = await pressEnding(pending.screen, "s", pressPlan({ a: grant("a", "end") }, { a: "keep" }, { kind: "app", clientId: "app" }));
  assert.deepEqual([got?.outcome, got?.status, got?.acknowledged], ["pending", 202, false]);
  const none = fakeScreen({ rows: ["a"], buttons: [], after: "pdpp-end-grants-complete" });
  assert.equal(await pressEnding(none.screen, "s", pressPlan({ a: grant("a", "end") }, { a: "keep" }, { kind: "active-grant", grantId: "a" })), null);
  assert.ok(!none.clicks.includes(ENDING_SCREEN.confirm));
});

it("pressEnding ends as a finding when the screen lists other grants, refuses, or keeps confirm disabled", async () => {
  const other = fakeScreen({ rows: ["a", "z"], buttons: ["pdpp-grants-end-app"], after: "pdpp-end-grants-complete" });
  await assert.rejects(() => pressEnding(other.screen, "s", pressPlan({ a: grant("a", "end") }, { a: "keep" }, { kind: "app", clientId: "app" })), /lists a, z where the server's review lists a/);
  const refused = fakeScreen({ rows: ["a"], buttons: ["pdpp-grants-end-app"], after: "pdpp-end-grants-error" });
  await assert.rejects(() => pressEnding(refused.screen, "s", pressPlan({ a: grant("a", "end") }, { a: "keep" }, { kind: "app", clientId: "app" })), /showed "refused"/);
  const disabled = fakeScreen({ rows: ["a"], buttons: ["pdpp-grants-end-app"], after: "pdpp-end-grants-complete", confirmDisabledAfterChoices: true });
  await assert.rejects(() => pressEnding(disabled.screen, "s", pressPlan({ a: grant("a", "end") }, { a: "keep" }, { kind: "app", clientId: "app" })), /kept its confirm control disabled/);
  const unsticky = fakeScreen({ rows: ["a"], buttons: ["pdpp-grants-end-app"], after: "pdpp-end-grants-complete", chosenSticks: false });
  await assert.rejects(() => pressEnding(unsticky.screen, "s", pressPlan({ a: grant("a", "end") }, { a: "keep" }, { kind: "app", clientId: "app" })), /did not show "keep" chosen/);
});

it("answerObserved turns what the page sent and was answered into the route's captured exchange", async () => {
  const answer = await answerObserved("http://account.test", "/api/pdpp-grants/end", {
    method: "POST",
    url: "http://account.test/api/pdpp-grants/end",
    requestBody: '{"action":"revoke"}',
    status: 202,
    headers: { "content-type": "application/json", "content-encoding": "gzip" },
    body: '{"outcome":{"kind":"pending"}}',
  });
  assert.equal(answer.status, 202);
  assert.deepEqual(answer.json, { outcome: { kind: "pending" } });
});

const SERVER = "http://127.0.0.1:18421";
const pageShowing = (fake: ReturnType<typeof fakeScreen>) =>
  ({ personalServerOrigin: SERVER, readScreen: async (_path: string, read: (screen: ScreenPage) => Promise<unknown>) => await read(fake.screen) }) as unknown as OwnerPage;
const depsFor = (all: readonly AffectedGrant[]): EndingDeps => ({ baseUrl: SERVER, sourceId: "s", affected: review(all), timed: () => false });

it("endThroughAccount presses the ending on the page and writes a screen line; with no choice it observes confirm disabled once and stays on the route", async () => {
  const before = process.env.PDPP_VANA_ENTRY;
  process.env.PDPP_VANA_ENTRY = "account";
  const fake = fakeScreen({ rows: ["a"], buttons: ["pdpp-grants-end-app"], after: "pdpp-end-grants-complete", disabledUntilChosen: true });
  registerOwnerPage(pageShowing(fake));
  try {
    const all = [grant("a", "end")];
    // A missing choice stays on the route, and the page is asked once whether confirm is enabled without one.
    assert.deepEqual(await endThroughAccount(depsFor(all), { grantIds: ["a"] }, {}, "test"), { route: WHY.choiceProbe });
    assert.deepEqual(fake.clicks, ["pdpp-grants-show-s", "pdpp-grants-end-app", "pdpp-end-grants-cancel"]);
    await endThroughAccount(depsFor(all), { grantIds: ["a"] }, {}, "test");
    assert.equal(fake.clicks.filter((id) => id === "pdpp-end-grants-cancel").length, 1, "the observation is made once");
    const done = await endThroughAccount(depsFor(all), { grantIds: ["a"] }, { a: "delete" }, "test");
    assert.ok("screen" in done);
    assert.equal(done.screen.status, 200);
    assert.ok(fake.clicks.includes("disposition-delete-a") && fake.clicks.includes(ENDING_SCREEN.confirm));
  } finally {
    unregisterOwnerPage(SERVER);
    if (before === undefined) delete process.env.PDPP_VANA_ENTRY;
    else process.env.PDPP_VANA_ENTRY = before;
  }
});

it("endThroughAccount stays on the route, saying so, when no Account page is in front of the server", async () => {
  const before = process.env.PDPP_VANA_ENTRY;
  process.env.PDPP_VANA_ENTRY = "account";
  try {
    assert.deepEqual(await endThroughAccount(depsFor([grant("a", "end")]), { grantIds: ["a"] }, { a: "keep" }, "test"), { route: WHY.noPage });
  } finally {
    if (before === undefined) delete process.env.PDPP_VANA_ENTRY;
    else process.env.PDPP_VANA_ENTRY = before;
  }
});

it("a confirm control that is enabled with no choice made is a finding, and the page is not asked twice once it was seen disabled", async () => {
  const before = process.env.PDPP_VANA_ENTRY;
  process.env.PDPP_VANA_ENTRY = "account";
  try {
    forgetNoChoiceObservation();
    const enabled = fakeScreen({ rows: ["a"], buttons: ["pdpp-grants-end-app"], after: "pdpp-end-grants-complete" });
    registerOwnerPage(pageShowing(enabled));
    await assert.rejects(() => observeNoChoice(depsFor([grant("a", "end")]), { grantIds: ["a"] }), /left its confirm control enabled with no choice made/);
    forgetNoChoiceObservation();
    const disabled = fakeScreen({ rows: ["a"], buttons: ["pdpp-grants-end-app"], after: "pdpp-end-grants-complete", disabledUntilChosen: true });
    registerOwnerPage(pageShowing(disabled));
    await observeNoChoice(depsFor([grant("a", "end")]), { grantIds: ["a"] });
    await observeNoChoice(depsFor([grant("a", "end")]), { grantIds: ["a"] });
    assert.equal(disabled.clicks.filter((id) => id === "pdpp-end-grants-cancel").length, 1);
  } finally {
    unregisterOwnerPage(SERVER);
    if (before === undefined) delete process.env.PDPP_VANA_ENTRY;
    else process.env.PDPP_VANA_ENTRY = before;
  }
});
