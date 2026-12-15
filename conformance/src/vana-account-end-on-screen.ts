// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// An ending the owner presses on Vana Account's own screen: open the end-access choice, pick keep or delete for each
// grant, press confirm, and read the state the screen then shows. The server and the app are observed after it as
// before; only the owner's action moves from the server's owner route to the screen a person uses.
//
// What goes through the screen, and what stays on its route, is decided here, in one place, from what the owner's review
// of the ending lists (GET .../owner/grants/affected) and what the screen offers:
//
//   - the grants the case ends are every active grant of one app (and the earlier-ended grants of that app have the
//     case's own choice): the app's "End access";
//   - the grant the case ends or decides is one that already ended and still holds data: that grant's own button;
//   - one active grant of an app with other active grants: the grant's own "End this access" when the screen shows it,
//     else the screen would end more than the case asks, and the case stays on the route.
//
// A case that sends a missing or invalid choice, arms a fault, or names a grant the server does not list stays on the
// route: a screen cannot send those. A screen that does not do what the server says it will (other grants, an effect
// the review does not list), or an ending that the screen reports as refused or unconfirmed, ends the case as a
// finding naming the difference. It never falls back to the route in silence.
import { recordProductExchange, stop } from "@pdpp/conformance-suite";
import { SCREEN, type EndDialogRow } from "./vana-account-owner-screens.ts";
import { inAccountEntry, ownerPageFor } from "./vana-account-routes.ts";
import { openGrantsList } from "./vana-account-screens.ts";
import { recordOwnerAction, WHY, type OwnerAction, type OwnerActionWhy } from "./vana-owner-action-path.ts";
import type { ScreenPage } from "./vana-ps-page.ts";

type Json = Record<string, unknown>;
const object = (value: unknown): Json => (typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : {});
const list = (value: unknown): Json[] => (Array.isArray(value) ? value.map(object) : []);

/** The ids of the end-access choice's confirm control and of the states the screen shows after it (Account's pdpp-end-grants-dialog.tsx). */
export const ENDING_SCREEN = {
  confirm: "pdpp-end-grants-confirm",
  /** In order of the owner's answer: 200, 202, 503, a refusal, an answer Account could not read. */
  outcome: [
    ["pdpp-end-grants-complete", "complete"],
    ["pdpp-end-grants-pending", "pending"],
    ["pdpp-end-grants-partial", "partial"],
    ["pdpp-end-grants-error", "refused"],
    ["pdpp-end-grants-unconfirmed", "unconfirmed"],
  ] as readonly (readonly [string, ScreenOutcome])[],
  /** The wait for the owner's answer to show. */
  answerMs: 60_000,
} as const;

export type ScreenOutcome = "complete" | "pending" | "partial" | "refused" | "unconfirmed";

/** What the owner's own review lists for one grant of an ending. */
export interface AffectedGrant {
  readonly grantId: string;
  readonly clientId: string;
  /** "end" for an active grant; "record" for one that already ended. */
  readonly effect: string;
  /** The choice the server has locked for the grant, if any. */
  readonly locked: "keep" | "delete" | null;
}

/** An owner's review of an ending, as the kit reads it from the server: null when the server did not list it (not a 200). */
export type AffectedReader = (query: Readonly<Record<string, string | readonly string[]>>) => Promise<readonly AffectedGrant[] | null>;

export function affectedGrantsOf(body: unknown): AffectedGrant[] {
  return list(object(body).grants).map((grant) => {
    const locked = grant.disposition_locked;
    return {
      grantId: String(grant.grant_id),
      clientId: String(grant.client_id),
      effect: String(grant.effect),
      locked: locked === "keep" || locked === "delete" ? locked : null,
    };
  });
}

/** What the case asks to end: grants by id, or every grant of an app. */
export type EndingAsk = { readonly grantIds: readonly string[] } | { readonly clientId: string };

export type Choices = Readonly<Record<string, string>>;

/** Which control the screen is pressed through. */
export type ScreenControl =
  | { readonly kind: "app"; readonly clientId: string }
  | { readonly kind: "ended-grant"; readonly grantId: string }
  | { readonly kind: "active-grant"; readonly grantId: string };

export type EndingPlan =
  | {
      readonly screen: true;
      readonly control: ScreenControl;
      /** The grants the screen's choice must list, with the effect the review gave each. */
      readonly rows: ReadonlyMap<string, AffectedGrant>;
      readonly choices: Readonly<Record<string, "keep" | "delete">>;
      readonly action: OwnerAction;
    }
  | { readonly screen: false; readonly why: OwnerActionWhy };

const route = (why: OwnerActionWhy): EndingPlan => ({ screen: false, why });
const isChoice = (value: unknown): value is "keep" | "delete" => value === "keep" || value === "delete";

/**
 * Decide how the owner ends this on the screen, or why it stays on the route. A pure function of the ask, the choices
 * the case sends and what the server's own review lists.
 */
export async function planEnding(input: {
  readonly ask: EndingAsk;
  readonly choices: Choices;
  readonly affected: AffectedReader;
  /** A fault or a timing is armed for the request just before it is sent. */
  readonly timed: boolean;
}): Promise<EndingPlan> {
  if (input.timed) return route(WHY.timed);
  const asked = "grantIds" in input.ask ? input.ask.grantIds : [];
  if ("grantIds" in input.ask && asked.length === 0) return route(WHY.choiceProbe);
  const named = "grantIds" in input.ask ? await input.affected({ action: "revoke", grant_id: asked }) : await input.affected({ action: "disconnect_client", client_id: input.ask.clientId });
  if (named === null || named.length === 0) return route(WHY.unlisted);
  const clients = new Set(named.map((grant) => grant.clientId));
  if (clients.size !== 1) return route(WHY.wider);
  const [clientId] = [...clients] as [string];
  const sent = Object.keys(input.choices);
  // The grants the server will end or record are each given a valid choice, and the case sends no choice for any other grant.
  const caseGrants = new Set(named.map((grant) => grant.grantId));
  if (sent.some((id) => !caseGrants.has(id))) return route(WHY.choiceProbe);
  const choices: Record<string, "keep" | "delete"> = {};
  for (const grant of named) {
    const choice = input.choices[grant.grantId];
    if (grant.locked !== null) {
      // A locked choice is the screen's, not the case's; a different one cannot be pressed.
      if (choice !== undefined && choice !== grant.locked) return route(WHY.choiceProbe);
      continue;
    }
    if (!isChoice(choice)) return route(WHY.choiceProbe);
    choices[grant.grantId] = choice;
  }
  const active = named.filter((grant) => grant.effect === "end");
  const ended = named.filter((grant) => grant.effect === "record");
  const rowsOf = (grants: readonly AffectedGrant[]) => new Map(grants.map((grant) => [grant.grantId, grant] as const));
  if ("clientId" in input.ask) {
    return { screen: true, control: { kind: "app", clientId }, rows: rowsOf(named), choices, action: "end-app" };
  }
  // The grants the case names: what the app's "End access" would act on is every active grant of the app and each ended
  // grant that still needs a choice.
  const whole = await input.affected({ action: "disconnect_client", client_id: clientId });
  if (whole === null) return route(WHY.unlisted);
  const wholeActive = whole.filter((grant) => grant.effect === "end").map((grant) => grant.grantId);
  const caseActive = active.map((grant) => grant.grantId);
  if (active.length > 0) {
    const sameActive = wholeActive.length === caseActive.length && wholeActive.every((id) => caseActive.includes(id));
    if (sameActive) {
      // The app's "End access" also lists the app's ended grants that still need a choice: the case must have chosen for each.
      const needed = whole.filter((grant) => grant.effect === "record" && grant.locked === null);
      if (needed.some((grant) => !isChoice(input.choices[grant.grantId]))) return route(WHY.wider);
      const chosen = { ...choices };
      for (const grant of needed) chosen[grant.grantId] = input.choices[grant.grantId] as "keep" | "delete";
      return { screen: true, control: { kind: "app", clientId }, rows: rowsOf(whole), choices: chosen, action: caseActive.length === 1 && ended.length === 0 ? "end-grant" : "end-grants" };
    }
    if (active.length === 1 && ended.length === 0) {
      const only = active[0] as AffectedGrant;
      return { screen: true, control: { kind: "active-grant", grantId: only.grantId }, rows: rowsOf([only]), choices, action: "end-grant" };
    }
    return route(WHY.wider);
  }
  if (ended.length === 1) {
    const only = ended[0] as AffectedGrant;
    return { screen: true, control: { kind: "ended-grant", grantId: only.grantId }, rows: rowsOf([only]), choices, action: "choose-held-data" };
  }
  return route(WHY.wider);
}

/** What the screen showed for an ending that was pressed. */
export interface ScreenEnding {
  readonly outcome: ScreenOutcome;
  /** The owner's answer the screen's state stands for: 200, 202, 503. */
  readonly status: number;
  readonly acknowledged: boolean;
  /** The dialog's text before confirm, and the state's text after it, for the case's evidence. */
  readonly text: string;
}

const STATUS: Readonly<Record<"complete" | "pending" | "partial", number>> = { complete: 200, pending: 202, partial: 503 };

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/** The button the plan's control names, when the screen shows one. */
async function controlButton(screen: ScreenPage, control: ScreenControl): Promise<string | null> {
  const candidates =
    control.kind === "app"
      ? [SCREEN.id.clientEnd(control.clientId)]
      : control.kind === "ended-grant"
        ? [SCREEN.id.grantChoose(control.grantId), SCREEN.id.grantEnd(control.grantId)]
        : [SCREEN.id.grantEnd(control.grantId)];
  for (const id of candidates) if ((await screen.count(id)) > 0) return id;
  return null;
}

/** Open the choice on a screen already showing the source's grants; null when the screen has no such control. */
async function openChoice(screen: ScreenPage, sourceId: string, control: ScreenControl): Promise<boolean> {
  await openGrantsList(screen, sourceId);
  const button = await controlButton(screen, control);
  if (button === null) return false;
  await screen.click(button);
  if (!(await screen.waitFor(SCREEN.id.choiceList, 30_000))) {
    throw stop.control("account-screen.end-access", `Account's ${button} did not open the end-access choice`);
  }
  return true;
}

/** The grants the open choice lists, each as the screen shows it. */
async function shownRows(screen: ScreenPage): Promise<Map<string, Pick<EndDialogRow, "locked" | "keepChecked" | "deleteChecked">>> {
  const rows = new Map<string, Pick<EndDialogRow, "locked" | "keepChecked" | "deleteChecked">>();
  for (const { id } of await screen.prefixed(SCREEN.id.grantPrefix)) {
    const grantId = id.slice(SCREEN.id.grantPrefix.length);
    rows.set(grantId, {
      locked: (await screen.count(SCREEN.id.locked(grantId))) > 0,
      keepChecked: await screen.checked(SCREEN.id.option("keep", grantId)),
      deleteChecked: await screen.checked(SCREEN.id.option("delete", grantId)),
    });
  }
  return rows;
}

/** The kit's pressing of the plan on a screen. Returns null, having changed nothing, when the screen has no such control. */
export async function pressEnding(screen: ScreenPage, sourceId: string, plan: Extract<EndingPlan, { screen: true }>): Promise<ScreenEnding | null> {
  if (!(await openChoice(screen, sourceId, plan.control))) return null;
  const shown = await shownRows(screen);
  const expected = [...plan.rows.keys()].sort();
  const found = [...shown.keys()].sort();
  if (expected.join(",") !== found.join(",")) {
    throw stop.control("account-screen.end-access", `Account's end-access choice lists ${found.join(", ") || "no grants"} where the server's review lists ${expected.join(", ")}`);
  }
  for (const [grantId, row] of plan.rows) {
    const shownRow = shown.get(grantId);
    if (row.locked !== null) {
      if (!shownRow?.locked) throw stop.control("account-screen.end-access", `Account's end-access choice does not show the choice the server locked for ${grantId}`);
      continue;
    }
    const choice = plan.choices[grantId] as "keep" | "delete";
    await screen.click(SCREEN.id.option(choice, grantId));
    if ((await screen.checked(SCREEN.id.option(choice, grantId))) !== true) {
      throw stop.control("account-screen.end-access", `Account's end-access choice did not show "${choice}" chosen for ${grantId} after it was pressed`);
    }
  }
  if ((await screen.attr(ENDING_SCREEN.confirm, "disabled")) !== null) {
    throw stop.control("account-screen.end-access", "Account's end-access choice kept its confirm control disabled with a choice made for every grant");
  }
  const before = (await screen.text(SCREEN.id.dialog)) ?? "";
  await screen.click(ENDING_SCREEN.confirm);
  const deadline = Date.now() + ENDING_SCREEN.answerMs;
  let outcome: ScreenOutcome | undefined;
  while (outcome === undefined && Date.now() < deadline) {
    for (const [id, kind] of ENDING_SCREEN.outcome) {
      // biome-ignore lint/performance/noAwaitInLoops: one element at a time, until one of the states is on the page
      if ((await screen.count(id)) > 0) {
        outcome = kind;
        break;
      }
    }
    if (outcome === undefined) await sleep(250);
  }
  const after = (await screen.text(SCREEN.id.dialog)) ?? "";
  const text = `Before confirm:\n${before}\nAfter confirm:\n${after}`;
  if (outcome === undefined) throw stop.control("account-screen.end-access", "Account's end-access choice showed no outcome after confirm was pressed");
  if (outcome === "refused" || outcome === "unconfirmed") {
    throw stop.control("account-screen.end-access", `Account's end-access choice showed "${outcome}" after confirm was pressed with a choice for every grant: ${after}`);
  }
  return { outcome, status: STATUS[outcome], acknowledged: outcome === "complete", text };
}

/** What a case's ending needs from the process: the page, the review reader and the armed-fault test. */
export interface EndingDeps {
  readonly baseUrl: string;
  readonly sourceId: string;
  readonly affected: AffectedReader;
  readonly timed: () => boolean;
  /** The artifact name the screen's text and picture are kept under. */
  readonly artifact?: string;
}

/** The screen ending the owner's action became, or why it stays on its route. */
export type EndingResult = { readonly screen: ScreenEnding } | { readonly route: OwnerActionWhy };

/**
 * End on Account's screen when the screen has the control and the case asks what that control does. The ledger line for
 * a screen ending is written here; the line for an ending that stays on its route is the caller's, with the reason this
 * returns.
 */
export async function endThroughAccount(deps: EndingDeps, ask: EndingAsk, choices: Choices, site: string): Promise<EndingResult> {
  if (!inAccountEntry()) return { route: WHY.noPage };
  const page = ownerPageFor(deps.baseUrl);
  if (!page) throw stop.control("account-entry.owner-page", `Vana Account's owner page in front of ${new URL(deps.baseUrl).origin} to end access on its screen`);
  const plan = await planEnding({ ask, choices, affected: deps.affected, timed: deps.timed() });
  if (!plan.screen) return { route: plan.why };
  const done = await page.readScreen(
    "/apps",
    async (screen) => {
      const pressed = await pressEnding(screen, deps.sourceId, plan);
      return { pressed, text: pressed?.text ?? "" };
    },
    deps.artifact ?? "end-access-pressed"
  );
  if (done.pressed === null) return { route: WHY.wider };
  recordOwnerAction({ action: plan.action, path: "screen", route: ENDING_SCREEN.confirm, site, grants: plan.rows.size });
  recordProductExchange({
    method: "POST",
    url: `${(globalThis.process.env.PDPP_VANA_ACCOUNT_URL ?? "").replace(/\/$/u, "")}/apps#${ENDING_SCREEN.confirm}`,
    requestHeaderNames: [],
    status: done.pressed.status,
    headers: { "content-type": "text/plain" },
    body: `The owner pressed ${ENDING_SCREEN.confirm} on Account's end-access choice (${[...plan.rows.keys()].map((id) => `${id}: ${plan.rows.get(id)?.locked ?? plan.choices[id]}`).join(", ")}); the screen then showed "${done.pressed.outcome}":\n${done.pressed.text}`,
  });
  return { screen: done.pressed };
}

/** The server's own review of an ending, read through the owner's token, as the planner wants it. */
export function affectedReader(read: (path: string) => Promise<{ readonly status: number; readonly json: unknown }>): AffectedReader {
  return async (query) => {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(query)) for (const one of Array.isArray(value) ? value : [value]) params.append(key, String(one));
    const reply = await read(`/pdpp/v1/owner/grants/affected?${params.toString()}`);
    return reply.status === 200 ? affectedGrantsOf(reply.json) : null;
  };
}
