// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Ending access on Account's screen: which control an ending goes through (or why it stays on its route), and what the
// kit presses and reads on the screen.

import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { affectedGrantsOf, answerObserved, endingSoonReader, OBSERVED_WAIT, type EndingDeps, endThroughAccount, forgetNoChoiceObservation, observeNoChoice, type AffectedGrant, type AffectedReader, ENDING_SCREEN, planEnding, pressEnding } from "../src/vana-account-end-on-screen.ts";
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
function fakeScreen(options: { rows: readonly string[]; buttons: readonly string[]; after: string; confirmDisabledAfterChoices?: boolean; chosenSticks?: boolean; disabledUntilChosen?: boolean;
  /** An outcome element already on the page before confirm is pressed (left from an earlier ending). */
  stale?: string;
  /** What is added besides `after` once confirm is pressed (default: nothing). */
  alsoAfter?: string;
  /** The status the page's own request is answered with (default: the one `after` stands for); null: no request is observed. */
  reply?: number | null;
  /** Rows listed twice. */
  duplicate?: boolean;
  /** Rows the dialog shows locked, with the option checked. */
  locked?: Record<string, "keep" | "delete" | "none">;
}) {
  const clicks: string[] = [];
  const checked = new Set<string>();
  const present = new Set<string>(["pdpp-grants-source-s", ...options.buttons, ...(options.stale ? [options.stale] : [])]);
  let open = false;
  let confirmed = false;
  const screen: ScreenPage = {
    url: "x",
    attr: async (id, name) => (id === ENDING_SCREEN.confirm && name === "disabled" && (options.confirmDisabledAfterChoices || (options.disabledUntilChosen && checked.size === 0)) ? "" : null),
    bodyText: async () => "",
    checked: async (id) => {
      const lock = id.startsWith("disposition-") ? Object.entries(options.locked ?? {}).find(([row]) => id.endsWith(`-${row}`)) : undefined;
      if (lock) return lock[1] !== "none" && id.startsWith(`disposition-${lock[1]}-`);
      return id.startsWith("disposition-") ? checked.has(id) : null;
    },
    click: async (id) => {
      clicks.push(id);
      if (options.buttons.includes(id)) open = true;
      if (id.startsWith("disposition-") && options.chosenSticks !== false) checked.add(id);
      if (id === ENDING_SCREEN.confirm) {
        present.add(options.after);
        if (options.alsoAfter) present.add(options.alsoAfter);
        confirmed = true;
      }
    },
    count: async (id) => {
      if (id.startsWith("pdpp-end-grants-complete") || id.startsWith("pdpp-end-grants-pending") || id.startsWith("pdpp-end-grants-error")) return present.has(id) ? 1 : 0;
      if (id.startsWith("disposition-locked-")) return Object.keys(options.locked ?? {}).some((row) => id.endsWith(`-${row}`)) ? 1 : 0;
      return present.has(id) ? 1 : 0;
    },
    fill: async () => undefined,
    lines: async () => null,
    prefixed: async (prefix) => (open && prefix === "pdpp-end-grant-" ? [...options.rows, ...(options.duplicate ? options.rows : [])].map((r) => ({ id: `${prefix}${r}`, text: "" })) : []),
    observed: async () => {
      if (!confirmed || options.reply === null) return null;
      const status = options.reply ?? (options.after === "pdpp-end-grants-pending" ? 202 : options.after === "pdpp-end-grants-partial" ? 503 : 200);
      return { method: "POST", url: "http://account.test/api/pdpp-grants/end", requestBody: "{}", status, headers: {}, body: "{}" };
    },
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

// ── The verdict rests on the product's own answer to this press, on a page that shows this press's outcome ──

const onePlan = () => pressPlan({ a: grant("a", "end") }, { a: "keep" }, { kind: "app", clientId: "app" });

it("an outcome element that was on the page before confirm is not this press's outcome", async () => {
  // The page already shows "complete" (left from an earlier ending); this press is refused. Without a baseline the stale element is read first.
  const fake = fakeScreen({ rows: ["a"], buttons: ["pdpp-grants-end-app"], after: "pdpp-end-grants-error", stale: "pdpp-end-grants-complete", reply: 409 });
  await assert.rejects(() => pressEnding(fake.screen, "s", onePlan()), /showed "refused"/);
});

it("an outcome with no request and answer observed from the page is not proven, and is never mapped to 200", async () => {
  OBSERVED_WAIT.ms = 0;
  try {
    const none = fakeScreen({ rows: ["a"], buttons: ["pdpp-grants-end-app"], after: "pdpp-end-grants-complete", reply: null });
    await assert.rejects(() => pressEnding(none.screen, "s", onePlan()), /no request to \/api\/pdpp-grants\/end with an answer was observed.*not proof/su);
  } finally {
    OBSERVED_WAIT.ms = 5_000;
  }
});

it("an outcome the page's own answer contradicts is a finding, and the status returned is the observed one", async () => {
  const refused = fakeScreen({ rows: ["a"], buttons: ["pdpp-grants-end-app"], after: "pdpp-end-grants-complete", reply: 409 });
  await assert.rejects(() => pressEnding(refused.screen, "s", onePlan()), /showed "complete".*answered 409/su);
  const pending = fakeScreen({ rows: ["a"], buttons: ["pdpp-grants-end-app"], after: "pdpp-end-grants-pending", reply: 200 });
  await assert.rejects(() => pressEnding(pending.screen, "s", onePlan()), /showed "pending".*answered 200/su);
  const good = fakeScreen({ rows: ["a"], buttons: ["pdpp-grants-end-app"], after: "pdpp-end-grants-pending" });
  const got = await pressEnding(good.screen, "s", onePlan());
  assert.equal(got?.status, 202);
  assert.equal(got?.sent?.status, 202);
});

it("a locked row must show the value the server locked, a row listed twice and a lock the server does not have are findings", async () => {
  const lockedPlan = pressPlan({ a: grant("a", "end", { locked: "delete" }) }, {}, { kind: "app", clientId: "app" });
  const marker = fakeScreen({ rows: ["a"], buttons: ["pdpp-grants-end-app"], after: "pdpp-end-grants-complete", locked: { a: "none" } });
  await assert.rejects(() => pressEnding(marker.screen, "s", lockedPlan), /does not show "delete" chosen/);
  const keepChosen = fakeScreen({ rows: ["a"], buttons: ["pdpp-grants-end-app"], after: "pdpp-end-grants-complete", locked: { a: "keep" } });
  await assert.rejects(() => pressEnding(keepChosen.screen, "s", lockedPlan), /does not show "delete" chosen/);
  const right = fakeScreen({ rows: ["a"], buttons: ["pdpp-grants-end-app"], after: "pdpp-end-grants-complete", locked: { a: "delete" } });
  assert.equal((await pressEnding(right.screen, "s", lockedPlan))?.status, 200);
  const twice = fakeScreen({ rows: ["a"], buttons: ["pdpp-grants-end-app"], after: "pdpp-end-grants-complete", duplicate: true });
  await assert.rejects(() => pressEnding(twice.screen, "s", onePlan()), /lists grant a more than once/);
  const extraLock = fakeScreen({ rows: ["a"], buttons: ["pdpp-grants-end-app"], after: "pdpp-end-grants-complete", locked: { a: "delete" } });
  await assert.rejects(() => pressEnding(extraLock.screen, "s", onePlan()), /locks grant a where the server's review locks nothing/);
});

it("grants of two sources are not one screen's action", async () => {
  const all = [grant("a", "end", { sourceId: "s1" }), grant("b", "end", { sourceId: "s2" })];
  assert.deepEqual(await plan(["a", "b"], { a: "keep", b: "keep" }, all), { screen: false, why: WHY.wider });
});

// ── endThroughAccount: the reason that decided, the missing control, the window, the ledger ──

async function inAccount<T>(fake: ReturnType<typeof fakeScreen> | undefined, body: () => Promise<T>): Promise<T> {
  const before = process.env.PDPP_VANA_ENTRY;
  const dir = mkdtempSync(join(homedir(), ".tmp", "end-on-screen-"));
  const pageDir = process.env.PDPP_VANA_PAGE_DIR;
  process.env.PDPP_VANA_ENTRY = "account";
  process.env.PDPP_VANA_PAGE_DIR = dir;
  if (fake) registerOwnerPage(pageShowing(fake));
  try {
    return await body();
  } finally {
    unregisterOwnerPage(SERVER);
    if (before === undefined) delete process.env.PDPP_VANA_ENTRY;
    else process.env.PDPP_VANA_ENTRY = before;
    if (pageDir === undefined) delete process.env.PDPP_VANA_PAGE_DIR;
    else process.env.PDPP_VANA_PAGE_DIR = pageDir;
    ledgerDir = dir;
  }
}
let ledgerDir = "";
const ledger = (): Record<string, unknown>[] => {
  const file = join(ledgerDir, "owner-action-paths.jsonl");
  return existsSync(file) ? readFileSync(file, "utf8").split("\n").filter(Boolean).map((line) => JSON.parse(line) as Record<string, unknown>) : [];
};

it("a control the page is built to have, and lacks, is a finding that names it, never the server route", async () => {
  const fake = fakeScreen({ rows: ["a"], buttons: [], after: "pdpp-end-grants-complete" });
  await inAccount(fake, async () => {
    await assert.rejects(() => endThroughAccount(depsFor([grant("a", "end")]), { grantIds: ["a"] }, { a: "keep" }, "test"), /shows none of pdpp-grants-end-app/);
  });
  const lines = ledger();
  assert.equal(lines.length, 1);
  assert.equal(lines[0]?.path, "screen");
  assert.match(String(lines[0]?.failed), /shows none of pdpp-grants-end-app/);
});

it("a refused press leaves a ledger line saying so, with its duration", async () => {
  const fake = fakeScreen({ rows: ["a"], buttons: ["pdpp-grants-end-app"], after: "pdpp-end-grants-error", reply: 409 });
  await inAccount(fake, async () => {
    await assert.rejects(() => endThroughAccount(depsFor([grant("a", "end")]), { grantIds: ["a"] }, { a: "keep" }, "test"), /showed "refused"/);
  });
  const [line] = ledger();
  assert.equal(line?.action, "end-grant");
  assert.match(String(line?.failed), /refused/);
  assert.equal(typeof line?.ms, "number");
});

it("the case's window decides before the absence of a page, and again just before confirm", async () => {
  await inAccount(undefined, async () => {
    assert.deepEqual(await endThroughAccount({ ...depsFor([grant("a", "end")]), timed: () => true }, { grantIds: ["a"] }, { a: "keep" }, "test"), { route: WHY.timed });
    assert.deepEqual(await endThroughAccount(depsFor([grant("a", "end")]), { grantIds: ["a"] }, { a: "keep" }, "test"), { route: WHY.noPage });
  });
  // The window opens while the page is being read: the planner's look finds it closed, the guard just before confirm finds it open.
  let looks = 0;
  const fake = fakeScreen({ rows: ["a"], buttons: ["pdpp-grants-end-app"], after: "pdpp-end-grants-complete" });
  await inAccount(fake, async () => {
    const opening = { ...depsFor([grant("a", "end")]), timed: () => ++looks > 1 };
    assert.deepEqual(await endThroughAccount(opening, { grantIds: ["a"] }, { a: "keep" }, "test"), { route: WHY.timed });
  });
  assert.ok(!fake.clicks.includes(ENDING_SCREEN.confirm), "confirm was not pressed");
});

it("a grant list that does not answer is an unknown end, which goes to the route with its own label", async () => {
  const fake = fakeScreen({ rows: ["a"], buttons: ["pdpp-grants-end-app"], after: "pdpp-end-grants-complete" });
  await inAccount(fake, async () => {
    const deps = { ...depsFor([grant("a", "end")]), endsSoon: endingSoonReader(async () => ({ status: 503, json: undefined })) };
    assert.deepEqual(await endThroughAccount(deps, { grantIds: ["a"] }, { a: "keep" }, "test"), { route: WHY.expiryUnknown });
  });
  assert.equal(fake.clicks.length, 0);
});

it("the no-choice observation is not made while the case's window is open", async () => {
  forgetNoChoiceObservation();
  const fake = fakeScreen({ rows: ["a"], buttons: ["pdpp-grants-end-app"], after: "pdpp-end-grants-complete", disabledUntilChosen: true });
  await inAccount(fake, async () => {
    await observeNoChoice({ ...depsFor([grant("a", "end")]), timed: () => true }, { grantIds: ["a"] });
  });
  assert.equal(fake.clicks.length, 0);
  forgetNoChoiceObservation();
});
