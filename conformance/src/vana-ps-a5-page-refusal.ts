// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Area A5, row k2pagerefusal: an owner decision the page ended on its own terminal error, with no way back to the app.

import type { PageDecision } from "./vana-ps-page.ts";

/** The page driver's words for a decision that ended on the page's own terminal error (vana-ps-page.ts, #endOnPageError). */
const PAGE_STOPPED =
  /^the page stopped on its own error \((?<code>[^)]*)\) with no way back to the app: (?<detail>[\s\S]*)$/u;
/** The Account route's answer to the decision, when the driver saw one: "[the Account route answered HTTP 400 {...}]". */
const ROUTE_ANSWER = /\[the Account route answered HTTP (?<status>\d{3}) /u;

/**
 * The owner's decision when the page ended on its own terminal error and sent the owner nowhere: that is what the
 * product's pages did with the decision, so it is the decision's outcome. The client never received a redirect, so none
 * is made here; the outcome carries the error code the page showed (`data-error-code`) and its text, and the status the
 * Account route answered when the driver saw one. The suite then judges it: a refusal duty reads that no `access_denied`
 * reached the app, a duty to issue a grant reads that no grant was issued.
 *
 * Returns null for every other way a decision can end (the page's button unavailable, no change on the page within the
 * wait, the refusal page's "Return to the app" not sending the owner on): those are not an answer and stay a stop.
 * It also returns null when the page's code is `access_denied`: that code on a page the owner cannot leave never reached
 * the app, so it must not read to the suite as the refusal the app receives.
 *
 * The status when the driver saw no error status is 400, the status of an OAuth `invalid_request` answer; it is a label
 * for "not completed", not an observed status, and no duty in the suite is decided by it (a refusal is judged on the
 * error code `access_denied`, which this outcome never carries).
 */
export function pageEndedWithoutReturn(decided: PageDecision): Response | null {
  if (decided.kind !== "refused") {
    return null;
  }
  const stopped = PAGE_STOPPED.exec(decided.reason);
  const { code, detail } = stopped?.groups ?? {};
  if (!(code && detail !== undefined) || code === "access_denied") {
    return null;
  }
  const seen = Number(ROUTE_ANSWER.exec(detail)?.groups?.status);
  const status = seen >= 400 ? seen : 400;
  return new Response(JSON.stringify({ error: code, error_description: detail }), {
    status,
    headers: { "content-type": "application/json" },
  });
}
