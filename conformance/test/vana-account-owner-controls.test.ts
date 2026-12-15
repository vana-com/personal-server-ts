// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Account's narrowing and erasure controls: what the kit presses and reads, and which asks stay on a route.

import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { endingSoonReader, ANSWER_WAIT, type AffectedGrant, type AffectedReader } from "../src/vana-account-end-on-screen.ts";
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
  /** The grants the open dialog lists (default: the one grant the control was pressed for). */
  readonly rows?: readonly string[];
  readonly grant?: string;
  /** The status the page's own request was answered with (default: the one the outcome stands for); null: no request observed. */
  readonly reply?: number | null;
}
function fakeScreen(options: Fake) {
  const clicks: string[] = [];
  const present = new Set<string>(["pdpp-grants-show-s", "pdpp-grants-source-s", "pdpp-grants-add-source", ...options.buttons]);
  let confirmed = false;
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
      if (id === "pdpp-end-grants-confirm" && options.after) {
        present.add(options.after);
        confirmed = true;
      }
      if (id === "pdpp-end-grants-confirm" && options.after === "pdpp-end-grants-complete") {
        present.add(CONTROL.id.narrowDone);
        present.add(CONTROL.id.narrowNext);
      }
    },
    count: async (id) => (present.has(id) ? 1 : 0),
    fill: async () => undefined,
    lines: async (id) => (id.startsWith("pdpp-erase-statements-") ? (options.statements ?? null) : id.startsWith("disposition-keep-statements") ? (options.keepLines ?? ["keep it"]) : id.startsWith("disposition-delete-statements") ? (options.deleteLines ?? ["delete it"]) : null),
    prefixed: async (prefix) => (prefix === "pdpp-end-grant-" && present.has("pdpp-end-grants-dialog") ? (options.rows ?? [options.grant ?? opened.split("-").slice(3).join("-")]).map((id) => ({ id: `${prefix}${id}`, text: "" })) : []),
    observed: async () => {
      if (!confirmed || options.reply === null) return null;
      const status = options.reply ?? (options.after === "pdpp-end-grants-pending" ? 202 : options.after === "pdpp-end-grants-partial" ? 503 : options.after === "pdpp-end-grants-complete" ? 200 : 409);
      return { method: "POST", url: "http://account.test/api/pdpp-grants/end", requestBody: "{}", status, headers: {}, body: "{}" };
    },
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
  // Each ask opens a fresh page, as the kit's own does.
  registerOwnerPage({
    personalServerOrigin: SERVER,
    readScreen: async (_path: string, read: (screen: ScreenPage) => Promise<unknown>) =>
      await read(fakeScreen({ buttons: [CONTROL.id.erase("old"), CONTROL.id.advance("act"), CONTROL.id.narrow("act")], mode: "auto", after: "pdpp-end-grants-complete", statements: ["The app deletes it."] }).screen),
  } as unknown as OwnerPage);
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
  assert.equal(await soon(["short"]), WHY.timed);
  assert.equal(await soon(["long", "none"]), null);
  assert.equal(await soon(["long", "short"]), WHY.timed);
  // A grant list that does not answer says nothing about when the grants end: unknown, with its own label, never "press the screen".
  assert.equal(await endingSoonReader(async () => ({ status: 503, json: undefined }), () => now)(["short"]), WHY.expiryUnknown);
  const before = process.env.PDPP_VANA_ENTRY;
  process.env.PDPP_VANA_ENTRY = "account";
  const fake = fakeScreen({ buttons: [CONTROL.id.advance("act")], mode: "auto", after: "pdpp-end-grants-complete", statements: ["The app deletes it."] });
  registerOwnerPage({ personalServerOrigin: SERVER, readScreen: async (_path: string, read: (screen: ScreenPage) => Promise<unknown>) => await read(fake.screen) } as unknown as OwnerPage);
  try {
    const deps = { baseUrl: SERVER, sourceId: "s", affected: review([grant("act", "end")]), timed: () => false, endsSoon: async () => WHY.timed };
    assert.deepEqual(await eraseThroughAccount(deps, "act", "at-end", "t"), { route: WHY.timed, grantState: "active" });
    assert.deepEqual(await narrowThroughAccount(deps, "act", "keep", "t"), { route: WHY.timed });
    assert.equal(fake.clicks.length, 0, "nothing was pressed");
  } finally {
    unregisterOwnerPage(SERVER);
    if (before === undefined) delete process.env.PDPP_VANA_ENTRY;
    else process.env.PDPP_VANA_ENTRY = before;
  }
});

// ── The ledger line of a narrowing or erasure, the window before the press, the dialog's rows, and the observed answer ──

const withLedger = async (fake: () => ReturnType<typeof fakeScreen>, body: () => Promise<void>): Promise<Record<string, unknown>[]> => {
  mkdirSync(join(homedir(), ".tmp"), { recursive: true });
  const dir = mkdtempSync(join(homedir(), ".tmp", "owner-controls-"));
  const before = { entry: process.env.PDPP_VANA_ENTRY, dir: process.env.PDPP_VANA_PAGE_DIR };
  process.env.PDPP_VANA_ENTRY = "account";
  process.env.PDPP_VANA_PAGE_DIR = dir;
  registerOwnerPage({ personalServerOrigin: SERVER, readScreen: async (_path: string, read: (screen: ScreenPage) => Promise<unknown>) => await read(fake().screen) } as unknown as OwnerPage);
  try {
    await body();
  } finally {
    unregisterOwnerPage(SERVER);
    if (before.entry === undefined) delete process.env.PDPP_VANA_ENTRY;
    else process.env.PDPP_VANA_ENTRY = before.entry;
    if (before.dir === undefined) delete process.env.PDPP_VANA_PAGE_DIR;
    else process.env.PDPP_VANA_PAGE_DIR = before.dir;
  }
  const file = join(dir, "owner-action-paths.jsonl");
  return existsSync(file) ? readFileSync(file, "utf8").split("\n").filter(Boolean).map((line) => JSON.parse(line) as Record<string, unknown>) : [];
};
const deps = (extra: Record<string, unknown> = {}) => ({ baseUrl: SERVER, sourceId: "s", affected: review([grant("act", "end"), grant("old", "record")]), timed: () => false, ...extra });

it("a narrowing and a deletion write their duration, and a refused one writes a line that says so", async () => {
  const done = await withLedger(() => fakeScreen({ buttons: [CONTROL.id.narrow("act"), CONTROL.id.advance("act")], mode: "auto", after: "pdpp-end-grants-complete", statements: ["The app deletes it."] }), async () => {
    assert.ok("screen" in (await narrowThroughAccount(deps(), "act", "keep", "t")));
    assert.ok("screen" in (await eraseThroughAccount(deps(), "act", "at-end", "t")));
  });
  assert.deepEqual(done.map((line) => [line.action, line.path, typeof line.ms, line.failed]), [["narrow", "screen", "number", undefined], ["erase", "screen", "number", undefined]]);
  const refused = await withLedger(() => fakeScreen({ buttons: [CONTROL.id.narrow("act")], mode: "auto", after: "pdpp-end-grants-error", reply: 409 }), async () => {
    await assert.rejects(() => narrowThroughAccount(deps(), "act", "keep", "t"), /showed "refused"/);
  });
  assert.equal(refused.length, 1);
  assert.match(String(refused[0]?.failed), /refused/);
  assert.equal(refused[0]?.path, "screen");
});

it("a control the page does not offer keeps the route, names the grant's state, and writes no failed line", async () => {
  const lines = await withLedger(() => fakeScreen({ buttons: [], mode: "auto", after: "pdpp-end-grants-complete" }), async () => {
    assert.deepEqual(await narrowThroughAccount(deps(), "act", "keep", "t"), { route: WHY.notOffered, state: "the grant's row is not on the screen" });
  });
  assert.equal(lines.filter((line) => line.failed !== undefined).length, 0);
});

it("an ended grant whose row shows the keep-or-delete choice, a deletion on record, or a pending mark is named, not failed", async () => {
  for (const [shown, state] of [
    ["pdpp-grant-choose-old", "the keep-or-delete choice for the held data is still offered"],
    ["pdpp-grant-erasure-old", "a deletion request or election is already on record"],
    ["pdpp-grant-pending-old", "its ending or choice is pending, and a pending row offers no action"],
  ] as const) {
    const lines = await withLedger(
      () => {
        const made = fakeScreen({ buttons: [], mode: "auto", after: "pdpp-end-grants-complete" });
        return { ...made, screen: { ...made.screen, count: async (id: string) => (id === "pdpp-grant-old" || id === shown ? 1 : await made.screen.count(id)) } };
      },
      async () => {
        assert.deepEqual(await eraseThroughAccount(deps(), "old", "now", "t"), { route: WHY.notOffered, grantState: "ended", state });
      },
    );
    assert.equal(lines.filter((line) => line.failed !== undefined).length, 0);
  }
  // The deletion request is also written in the row's own words.
  await withLedger(
    () => {
      const made = fakeScreen({ buttons: [], mode: "auto", after: "pdpp-end-grants-complete" });
      return { ...made, screen: { ...made.screen, count: async (id: string) => (id === "pdpp-grant-old" ? 1 : await made.screen.count(id)), text: async (id: string) => (id === "pdpp-grant-old" ? "Ended. Deletion request: requested on Dec 15." : await made.screen.text(id)) } };
    },
    async () => {
      assert.deepEqual(await eraseThroughAccount(deps(), "old", "now", "t"), { route: WHY.notOffered, grantState: "ended", state: "a deletion request or election is already on record" });
    },
  );
});

it("the case's window decides before the absence of a page, and a window that opens before confirm keeps the press unsent", async () => {
  const before = process.env.PDPP_VANA_ENTRY;
  process.env.PDPP_VANA_ENTRY = "account";
  try {
    assert.deepEqual(await narrowThroughAccount(deps({ timed: () => true }), "act", "keep", "t"), { route: WHY.timed });
    assert.deepEqual(await eraseThroughAccount(deps({ timed: () => true }), "act", "at-end", "t"), { route: WHY.timed });
    assert.deepEqual(await narrowThroughAccount(deps(), "act", "keep", "t"), { route: WHY.noPage });
  } finally {
    if (before === undefined) delete process.env.PDPP_VANA_ENTRY;
    else process.env.PDPP_VANA_ENTRY = before;
  }
  let looks = 0;
  let screen: ReturnType<typeof fakeScreen> | undefined;
  await withLedger(() => (screen = fakeScreen({ buttons: [CONTROL.id.narrow("act")], mode: "auto", after: "pdpp-end-grants-complete" })), async () => {
    assert.deepEqual(await narrowThroughAccount(deps({ timed: () => ++looks > 1 }), "act", "keep", "t"), { route: WHY.timed });
  });
  assert.ok(!screen?.clicks.includes("pdpp-end-grants-confirm"));
});

it("a dialog that lists another grant is a finding, and an unknown end goes to the route with its own label", async () => {
  await withLedger(() => fakeScreen({ buttons: [CONTROL.id.narrow("act")], mode: "auto", after: "pdpp-end-grants-complete", rows: ["act", "other"] }), async () => {
    await assert.rejects(() => narrowThroughAccount(deps(), "act", "keep", "t"), /lists act, other where only grant act was asked for/);
  });
  const shown = await withLedger(() => fakeScreen({ buttons: [CONTROL.id.advance("act")], mode: "auto", after: "pdpp-end-grants-complete", statements: ["The app deletes it."] }), async () => {
    const unknown = deps({ endsSoon: endingSoonReader(async () => ({ status: 503, json: undefined })) });
    assert.deepEqual(await eraseThroughAccount(unknown, "act", "at-end", "t"), { route: WHY.expiryUnknown, grantState: "active" });
  });
  assert.deepEqual(shown, []);
});

it("an answer the page's own request contradicts is a finding for narrowing and deletion too", async () => {
  await withLedger(() => fakeScreen({ buttons: [CONTROL.id.erase("old")], mode: "auto", after: "pdpp-end-grants-complete", statements: ["The app deletes it."], reply: null }), async () => {
    ANSWER_WAIT.ms = 0;
    try {
      await assert.rejects(() => eraseThroughAccount(deps(), "old", "now", "t"), /sent no POST to \/api\/pdpp-grants\/erasure for it with an answer/);
    } finally {
      ANSWER_WAIT.ms = 60_000;
    }
  });
});

it("a narrowing or erasure dialog that lists no grant row is a finding", async () => {
  await withLedger(() => fakeScreen({ buttons: [CONTROL.id.narrow("act")], mode: "auto", after: "pdpp-end-grants-complete", rows: [] }), async () => {
    await assert.rejects(() => narrowThroughAccount(deps(), "act", "keep", "t"), /lists no grant where only grant act was asked for/);
  });
  await withLedger(() => fakeScreen({ buttons: [CONTROL.id.erase("old")], mode: "auto", after: "pdpp-end-grants-complete", statements: ["The app deletes it."], rows: [] }), async () => {
    await assert.rejects(() => eraseThroughAccount(deps(), "old", "now", "t"), /lists no grant where only grant old was asked for/);
  });
});

it("a grant list that answers but does not list the grant, or gives an end time that cannot be read, is an unknown end", async () => {
  const now = Date.UTC(2026, 11, 15, 2, 0, 0);
  const list = (grants: unknown[]) => endingSoonReader(async () => ({ status: 200, json: { grants } }), () => now);
  assert.equal(await list([{ grant_id: "other", expires_at: new Date(now + 3_600_000).toISOString() }])(["g"]), WHY.expiryUnknown);
  assert.equal(await list([{ grant_id: "g", expires_at: "not a time" }])(["g"]), WHY.expiryUnknown);
  assert.equal(await list([{ grant_id: "g", expires_at: 12345 }])(["g"]), WHY.expiryUnknown);
  assert.equal(await list([{ grant_id: "g" }])(["g"]), null, "a grant with no end time has no end");
  assert.equal(await list([{ grant_id: "g", expires_at: null }])(["g"]), null);
  assert.equal(await list([{ grant_id: "g", expires_at: new Date(now + 10_000).toISOString() }, { grant_id: "h", expires_at: "x" }])(["g", "h"]), WHY.timed);
});

