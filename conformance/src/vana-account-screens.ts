// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// What Vana's owner is shown, and where. In Vana the owner reads Account's screens, not the Personal Server's JSON. A
// rule that says what the owner must be shown (endings, erasure, review of a request) is judged on a display the owner
// can reach.
//
// Where Account shows the server's text unchanged, a case may judge on the server's JSON. Those displays and the
// Account tests that pin them (apps/account in unity-surfaces):
//   affected set (keep/delete, neither preselected, statements, durability)
//       src/components/account-flows/pdpp-end-grants-dialog.tsx; tests pdpp-end-grants-dialog.test.tsx (AS-41)
//   erasure stage summary, statements, deletion date only from a reported receipt, each recorded stage and each
//   retained report's end in the form the app gave
//       src/components/account-flows/pdpp-grants-screen.tsx (GrantRow, ErasureStages); tests
//       pdpp-grants-screen.test.tsx, pdpp-grants-screen-erasure.test.tsx
//   history statement while the history is not current, pending marks
//       same file (GrantList)
//   recovery review (client, source, purpose, issue date, the server's statement)
//       src/app/pdpp/authorize/pdpp-recovery-review.tsx. It shows a source by name and a date in a long form, not the
//       server's source_id and instant, so a case reads the page's text (readRecoveryPage below).
//
// The decommission review is read through Account: the case reads Account's own reply to the page's data request
// (GET /api/pdpp-grants/decommission) and the page itself, and requires that the page shows what the server holds
// (compareDecommissionScreen). A page that differs ends the case as "not run" naming the difference.

import { pdppRequest, type PdppResponse, recordProductExchange, stop } from "@pdpp/conformance-suite";
import type { OwnerPage, ScreenPage } from "./vana-ps-page.ts";

type Json = Record<string, unknown>;
const object = (value: unknown): Json =>
  typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : {};
const list = (value: unknown): Json[] => (Array.isArray(value) ? value.map(object) : []);
const squash = (text: string): string => text.replace(/\s+/gu, " ").trim();

/** One decommission row as the page shows it. */
export interface DecommissionPageRow {
  readonly chooseOffered: boolean;
  readonly disposition: string | null;
  /** The text of the keep and delete statements the row lists, joined as the page renders them. */
  readonly options: string | null;
  readonly stage: string | null;
  readonly warning: string | null;
}

/** What the decommission review shows. */
export interface DecommissionPage {
  readonly confirmed: string | null;
  readonly rows: ReadonlyMap<string, DecommissionPageRow>;
}

const CHOSEN: Readonly<Record<string, string>> = {
  keep: "You chose: the app may keep this data.",
  delete: "You chose: the app must delete this data.",
};
const UNDECIDED = "You have not chosen yet whether the app keeps or deletes this data.";

/** Where the page differs from what the server holds; empty when it shows all of it. */
export function compareDecommissionScreen(page: DecommissionPage, served: unknown): string[] {
  const view = object(served);
  const grants = list(view.grants);
  const differences: string[] = [];
  const held = new Set(grants.map(({ grant_id }) => String(grant_id)));
  for (const id of held) if (!page.rows.has(id)) differences.push(`the page shows no row for grant ${id}`);
  for (const id of page.rows.keys()) if (!held.has(id)) differences.push(`the page shows grant ${id}, which the server does not hold`);
  const confirmed = typeof view.confirmed_at === "string" ? `Decommission confirmed ${view.confirmed_at.slice(0, 10)}.` : null;
  if (page.confirmed !== confirmed) differences.push(`the page says ${JSON.stringify(page.confirmed)} for the confirmation, the server holds ${JSON.stringify(confirmed)}`);
  for (const grant of grants) {
    const id = String(grant.grant_id);
    const row = page.rows.get(id);
    if (!row) continue;
    const stage = typeof grant.stage === "string" ? `Stage: ${grant.stage.replaceAll("_", " ")}` : null;
    if (row.stage !== stage) differences.push(`grant ${id}: the page says ${JSON.stringify(row.stage)}, the server holds ${JSON.stringify(stage)} for the stage`);
    const disposition = typeof grant.disposition === "string" ? (CHOSEN[grant.disposition] ?? null) : UNDECIDED;
    if (row.disposition !== disposition) differences.push(`grant ${id}: the page says ${JSON.stringify(row.disposition)} for the choice, the server holds ${JSON.stringify(disposition)}`);
    const warning = typeof grant.warning === "string" ? squash(grant.warning) : null;
    if (row.warning !== warning) differences.push(`grant ${id}: the page warns ${JSON.stringify(row.warning)}, the server holds ${JSON.stringify(warning)}`);
    if (grant.stage === "offered") {
      const options = object(grant.options);
      const keep = object(options.keep);
      const statements = Array.isArray(object(options.delete).statements) ? (object(options.delete).statements as unknown[]) : [];
      const expected = squash([keep.surviving_use, keep.retention_limit, ...statements].filter((entry) => typeof entry === "string").join(""));
      if (row.options !== expected) differences.push(`grant ${id}: the page lists ${JSON.stringify(row.options)} as the choices, the server holds ${JSON.stringify(expected)}`);
      if (!row.chooseOffered) differences.push(`grant ${id}: the page offers no way to choose keep or delete`);
    }
  }
  return differences;
}

const REVIEW = (source: string) => `pdpp-decommission-review-${source}`;
const GRANT_PREFIX = "pdpp-decommission-grant-";

/** Open the owner's grants for one source on Account's "Apps with access to your data" screen (adding the source if it is not listed). */
export async function openGrantsList(screen: ScreenPage, sourceId: string): Promise<void> {
  if (!(await screen.waitFor(`pdpp-grants-source-${sourceId}`, 30_000))) {
    await screen.fill("pdpp-grants-add-source", sourceId);
    await screen.click("pdpp-grants-add-source-submit");
  }
  await screen.click(`pdpp-grants-show-${sourceId}`);
  if (!(await screen.waitFor(`pdpp-grants-list-${sourceId}`, 60_000))) throw stop.control("account-screen.grants", `Account's grants screen for ${sourceId} did not list the owner's grants`);
}

/** Read the decommission review on Account's "Apps with access to your data" screen. */
export async function readDecommissionPage(screen: ScreenPage, sourceId: string): Promise<{ page: DecommissionPage; text: string; differences: string[] }> {
  const differences: string[] = [];
  await openGrantsList(screen, sourceId);
  await screen.click(`pdpp-decommission-show-${sourceId}`);
  if (!(await screen.waitFor(REVIEW(sourceId), 30_000))) {
    throw stop.control("account-screen.decommission", `Account's decommission review for ${sourceId} did not appear (${(await screen.text(`pdpp-decommission-failed-${sourceId}`)) ?? "no message"})`);
  }
  const rows = new Map<string, DecommissionPageRow>();
  const ids = (await screen.prefixed(GRANT_PREFIX)).map(({ id }) => id.slice(GRANT_PREFIX.length));
  for (const id of ids) {
    rows.set(id, {
      stage: await screen.text(`pdpp-decommission-stage-${id}`),
      disposition: await screen.text(`pdpp-decommission-disposition-${id}`),
      warning: await screen.text(`pdpp-decommission-warning-${id}`),
      options: await screen.text(`pdpp-decommission-options-${id}`),
      chooseOffered: (await screen.count(`pdpp-decommission-choose-${id}`)) > 0,
    });
  }
  const page: DecommissionPage = { confirmed: await screen.text(`pdpp-decommission-confirmed-${sourceId}`), rows };
  const text = (await screen.text(REVIEW(sourceId))) ?? "";
  // A choice the page offers is a choice the owner can make: open each one, see keep and delete with neither selected, close it.
  for (const [id, row] of rows) {
    if (!row.chooseOffered) continue;
    await screen.click(`pdpp-decommission-choose-${id}`);
    if (!(await screen.waitFor("pdpp-end-grants-list", 30_000))) {
      differences.push(`grant ${id}: the choice did not open`);
      continue;
    }
    const keep = await screen.checked(`disposition-keep-${id}`);
    const del = await screen.checked(`disposition-delete-${id}`);
    if (keep === null || del === null) differences.push(`grant ${id}: the choice does not offer both keep and delete`);
    else if (keep || del) differences.push(`grant ${id}: the choice opens with ${keep ? "keep" : "delete"} selected`);
    await screen.click("pdpp-end-grants-cancel");
    // Closing reloads the list; the review is shown again once it has.
    await screen.waitFor(REVIEW(sourceId), 30_000);
  }
  return { page, text, differences };
}

export interface AccountDecommissionDeps {
  /** Account's origin and the owner's session cookie value. */
  readonly accountOrigin: string;
  readonly sessionCookie: string;
  readonly page: OwnerPage | undefined;
  readonly sourceId: string;
  readonly personalServerOrigin: string;
  /** The server's own answer, the one the page's data comes from. */
  readonly served: () => Promise<PdppResponse>;
  readonly ownerToken: () => Promise<string | null>;
}

export const ACCOUNT_DECOMMISSION_PATH = "/api/pdpp-grants/decommission";

/**
 * Account's reply to the page's decommission request, after the page was read and found to show what the server holds.
 * The reply is Account's own (the suite records it); the page's text is kept on the case as a recorded exchange.
 */
export async function accountDecommissionReply(deps: AccountDecommissionDeps): Promise<PdppResponse> {
  if (!deps.page) throw stop.control("account-entry.owner-page", `Vana Account's owner page in front of ${deps.personalServerOrigin} to read its decommission review`);
  const token = await deps.ownerToken();
  if (!token) throw stop.fixture("disposable-lifecycle-owner", "An owner token for the synthetic source of the separate server");
  const served = await deps.served();
  const { page, text, differences } = await deps.page.readScreen(
    "/apps",
    (screen) => readDecommissionPage(screen, deps.sourceId),
    "decommission-review"
  );
  const found = [...differences, ...compareDecommissionScreen(page, served.json)];
  recordProductExchange({
    method: "GET",
    url: `${deps.accountOrigin}/apps`,
    requestHeaderNames: [],
    status: 200,
    headers: { "content-type": "text/plain" },
    body: `The decommission review as Account's page shows it:\n${text}`,
  });
  if (found.length > 0) {
    throw stop.control("account-screen.decommission", `Account's decommission review differs from what the server holds: ${found.join("; ")}`);
  }
  await deps.page.select();
  return await pdppRequest(deps.accountOrigin, ACCOUNT_DECOMMISSION_PATH, {
    headers: {
      cookie: `vana_account_session=${deps.sessionCookie}`,
      "x-pdpp-owner-token": token,
      "x-personal-server-origin": deps.personalServerOrigin,
    },
  });
}
