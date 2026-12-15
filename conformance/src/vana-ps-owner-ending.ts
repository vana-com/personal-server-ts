// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// What the owner is shown when ending or narrowing a grant, read from the routes the owner's own app reads.
//
// Two members use it: the authorization family's `narrowing(grantId)` (the review before the owner's final choice)
// and the token family's `observeOwnerErasureConfirmation` (what the owner sees after choosing delete). Both only
// read what the server answers; the choice itself is the kit's existing owner ending (POST /pdpp/v1/revoke).
// Nothing here writes the text the owner sees, and a reply the server does not give leaves the member returning null.
//
// In the Account entry (the owner reads Account's screens, not the server's JSON) the choice and the receipt view are read
// on Account's screen (vana-account-owner-screens.ts); the server's reply is read beside it to say which grant, which app
// and which source the screen is read for, and for the statements the signed readings are bound to.

import { ProductAnswer, stop } from "@pdpp/conformance-suite";
import { compareEndDialog, endDialogOnAccount, erasureOnAccount, instantOf } from "./vana-account-owner-screens.ts";
import { inAccountEntry } from "./vana-account-routes.ts";

type Json = Record<string, unknown>;
const object = (value: unknown): Json =>
  typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : {};
const strings = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === "string" && entry.trim().length > 0) : [];

/** What the owner's ending routes need from the kit's wiring: the server, an owner token per source, and the ending itself. */
export interface OwnerEndingRoutes {
  readonly baseUrl: string;
  readonly end: (grantId: string, disposition: "keep" | "delete", servedBy?: string) => Promise<void>;
  readonly http: typeof fetch;
  /** The owner's bearer for one source; the server scopes an owner token to one source. */
  readonly ownerFor: (sourceId: string) => Promise<string>;
  /** The sources to try, the deployment's own first. */
  readonly sources: () => readonly string[];
}

/** One GET with the owner's token for each source until the server serves the grant (it answers another source's grant 403 or 404). */
async function ownerRead(routes: OwnerEndingRoutes, path: string, name: string, only?: string) {
  let last: { status: number; body: unknown } = { status: 0, body: undefined };
  for (const sourceId of only === undefined ? routes.sources() : [only]) {
    // biome-ignore lint/performance/noAwaitInLoops: the next source is tried only when this one's token is not served
    const owner = await routes.ownerFor(sourceId);
    const response = await routes.http(`${routes.baseUrl}${path}`, { headers: { authorization: `Bearer ${owner}` } });
    const body = (await response.json().catch(() => undefined)) as unknown;
    if (response.ok) {
      return { status: response.status, body, source: sourceId };
    }
    last = { status: response.status, body };
    if (response.status !== 403 && response.status !== 404) {
      break;
    }
  }
  // The server's own refusal, passed through unchanged.
  throw new ProductAnswer(name, { status: last.status, body: last.body, request: { method: "GET", url: `${routes.baseUrl}${path}` } });
}

/**
 * The owner's review for narrowing one grant, before the final choice (GET /pdpp/v1/owner/grants/affected?action=narrowing).
 * `keep` and `delete` are the statements the server gives for each option, in the order it gives them; `preselected` is
 * what the server preselects (Core says neither). Returns null when the reply carries no entry for the grant or no text
 * for an option, so a review the owner was not shown is never filled in by the kit.
 */
export function vanaNarrowing(routes: OwnerEndingRoutes) {
  return async (grantId: string) => {
    const query = new URLSearchParams({ action: "narrowing", grant_id: grantId });
    const answer = await ownerRead(routes, `/pdpp/v1/owner/grants/affected?${query.toString()}`, "ownerReview");
    const entry = object(
      (Array.isArray(object(answer.body).grants) ? (object(answer.body).grants as unknown[]) : []).find(
        (grant) => object(grant).grant_id === grantId
      )
    );
    const options = object(entry.options);
    const keepOption = object(options.keep);
    const keep = [keepOption.surviving_use, keepOption.retention_limit]
      .filter((line): line is string => typeof line === "string" && line.trim().length > 0)
      .join("\n");
    const remove = strings(object(options.delete).statements).join("\n");
    if (keep.length === 0 || remove.length === 0) {
      return null;
    }
    const onScreen = inAccountEntry() ? await narrowingOnScreen(routes, answer, grantId) : undefined;
    return {
      // On Account's screen, an option the owner is not shown has no statement: the review then does not offer it.
      keep: onScreen && !onScreen.keep ? "" : keep,
      delete: onScreen && !onScreen.delete ? "" : remove,
      // The read state this view states for the grant (the server's `read_state`), so the case need not observe it twice.
      readState: typeof entry.read_state === "string" ? entry.read_state : null,
      // What the owner is shown is what is checked on the screen; the server's own `preselected` is not the owner's view.
      preselected: (onScreen
        ? onScreen.preselected
        : entry.preselected === "keep" || entry.preselected === "delete"
          ? entry.preselected
          : null) as "keep" | "delete" | null,
      // The ending uses the token of the source whose owner route served this grant's review (a 200 on this read).
      finish: (disposition: "keep" | "delete") => routes.end(grantId, disposition, answer.source),
    };
  };
}

/**
 * Account's end-access choice for the app the grant belongs to: which options the owner is shown for the grant and
 * which, if any, is already chosen. A screen that differs from the server's review of that ending in anything else (the
 * grants, the effect, the statements' numbers) ends the case as "not run" naming the difference.
 */
async function narrowingOnScreen(
  routes: OwnerEndingRoutes,
  answer: { readonly body: unknown; readonly source: string },
  grantId: string
): Promise<{ keep: boolean; delete: boolean; preselected: "keep" | "delete" | null }> {
  // Which app the grant belongs to: the owner's grant list names it. The screen's "End access" is the app's.
  const listing = await ownerRead(routes, "/pdpp/v1/grants", "ownerReview", answer.source);
  const row = object((Array.isArray(object(listing.body).grants) ? (object(listing.body).grants as unknown[]) : []).find((grant) => object(grant).grant_id === grantId));
  const clientId = typeof row.client_id === "string" ? row.client_id : undefined;
  if (clientId === undefined) throw stop.fixture("owner-narrowing-review", `The owner's grant list names no app for grant ${grantId}, so Account's "End access" for it cannot be opened.`);
  const dialog = await endDialogOnAccount(routes.baseUrl, answer.source, { clientId, grantId });
  const row2 = dialog.rows.get(grantId);
  if (!dialog.opened || !row2) return { keep: false, delete: false, preselected: null };
  // Account offers no "narrowing"; its interactive ending is the app's "End access", which the server reviews as
  // `disconnect_client`. The screen is compared with that review (the narrowing review states one more delete statement).
  const query = new URLSearchParams({ action: "disconnect_client", client_id: clientId });
  const served = await ownerRead(routes, `/pdpp/v1/owner/grants/affected?${query.toString()}`, "ownerReview", answer.source);
  const found = compareEndDialog(dialog, served.body, [grantId], false);
  if (found.length > 0) throw stop.control("account-screen.end-access", `Account's end-access choice differs from the server's review for grant ${grantId}: ${found.join("; ")}`);
  return {
    keep: row2.keepChecked !== null && (row2.keepLines?.length ?? 0) > 0,
    delete: row2.deleteChecked !== null && (row2.deleteLines?.length ?? 0) > 0,
    preselected: row2.keepChecked ? "keep" : row2.deleteChecked ? "delete" : null,
  };
}

/**
 * The delete statements the owner's grant view carries once the owner has chosen delete (GET /pdpp/v1/grants,
 * the grant's lifecycle.erasure.statements), read for the two things Core asks the confirmation to separate: the
 * duties the app takes on, and that they are not proof the app deleted anything. Each boolean is read from the
 * reply's own sentences; a reply with no statements for the grant is not read (null).
 */
export function vanaErasureConfirmation(routes: OwnerEndingRoutes) {
  return async (grantId: string) => {
    const answer = await ownerRead(routes, "/pdpp/v1/grants", "ownerReview");
    const grants = Array.isArray(object(answer.body).grants) ? (object(answer.body).grants as unknown[]) : [];
    const entry = object(grants.find((grant) => object(grant).grant_id === grantId));
    const statements = strings(object(object(entry.lifecycle).erasure).statements);
    if (statements.length === 0) {
      return null;
    }
    return {
      clientDutiesShown: statements.some((line) => /\b(?:the app|it) must (?:stop using|delete)\b/iu.test(line)),
      remoteDeletionUnproven: statements.some((line) => /\bnot proof of remote deletion\b/iu.test(line)),
    };
  };
}

/**
 * The receipt stage the owner's grant view shows for a grant's erasure instruction (GET /pdpp/v1/grants, the grant's
 * lifecycle.erasure): its latest stage, the receipt time the client reported, and the deletion date. Only what the
 * server's own reply carries is read; a reply with no erasure entry for the grant is not read (null). The case wraps
 * this read in `decidingRun`, so it is kept as an exchange the verdict rests on.
 */
export function vanaOwnerReceiptView(routes: OwnerEndingRoutes) {
  return async (grantId: string) => {
    if (inAccountEntry()) return await receiptOnScreen(routes, grantId);
    const answer = await ownerRead(routes, "/pdpp/v1/grants", "ownerReview");
    const grants = Array.isArray(object(answer.body).grants) ? (object(answer.body).grants as unknown[]) : [];
    const erasure = object(object(object(grants.find((grant) => object(grant).grant_id === grantId)).lifecycle).erasure);
    const stage = typeof erasure.latest_stage === "string" ? erasure.latest_stage.replaceAll("_", "-") : undefined;
    if (stage === undefined) {
      return null;
    }
    const time = (value: unknown): number | undefined => {
      const at = typeof value === "string" ? Date.parse(value) : Number.NaN;
      return Number.isFinite(at) ? at : undefined;
    };
    const receiptAt = time(object(object(erasure.stages).receipt_reported).reported_at);
    const deletionDate = time(erasure.deletion_due_by);
    return {
      stage,
      ...(receiptAt !== undefined && { receiptAt }),
      ...(deletionDate !== undefined && { deletionDate }),
    };
  };
}

/**
 * The receipt stage on Account's grants screen: the stage the screen lists deepest for the grant's erasure request, a
 * receipt time only when the screen lists "receipt reported", a deletion date only when the screen states one. The screen
 * gives days; a case that compares an instant is given the server's instant when it falls on the day the screen states
 * (the server's grant list is read for that instant alone, never for whether a receipt or a date is shown).
 */
async function receiptOnScreen(routes: OwnerEndingRoutes, grantId: string) {
  const seen = await erasureOnAccount(routes.baseUrl, routes.sources(), grantId);
  if (!seen.row || seen.stage === null) return null;
  const served = await servedInstants(routes, grantId);
  const receiptDay = seen.stageDays.get("receipt-reported");
  return {
    stage: seen.stage,
    ...(receiptDay !== undefined && { receiptAt: instantOf(receiptDay, served.receiptAt) }),
    ...(seen.deletionDay !== null && { deletionDate: instantOf(seen.deletionDay, served.deletionDate) }),
  };
}

/** The server's instants for a grant's receipt and deletion date, when it states them; used only to refine a day the screen states. */
async function servedInstants(routes: OwnerEndingRoutes, grantId: string): Promise<{ receiptAt?: number; deletionDate?: number }> {
  try {
    const answer = await ownerRead(routes, "/pdpp/v1/grants", "ownerReview");
    const grants = Array.isArray(object(answer.body).grants) ? (object(answer.body).grants as unknown[]) : [];
    const erasure = object(object(object(grants.find((grant) => object(grant).grant_id === grantId)).lifecycle).erasure);
    const time = (value: unknown): number | undefined => {
      const at = typeof value === "string" ? Date.parse(value) : Number.NaN;
      return Number.isFinite(at) ? at : undefined;
    };
    const receiptAt = time(object(object(erasure.stages).receipt_reported).reported_at);
    const deletionDate = time(erasure.deletion_due_by);
    return { ...(receiptAt !== undefined && { receiptAt }), ...(deletionDate !== undefined && { deletionDate }) };
  } catch {
    return {};
  }
}
