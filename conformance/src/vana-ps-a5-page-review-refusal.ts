// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Row k1c (area A5): the refusal the owner's page itself received.
//
// When the Personal Server refuses a request at the owner's review, Account's page makes the review call, is answered
// with the refusal and shows "This request cannot be approved". That answer is the product's first answer on the route
// the case observes. The page records it (src/vana-ps-page.ts, `PageReviewRefusal`); this module turns it into the
// Response the suite's refusal-after-entry branch reads, so the case is decided from it and no second request is made.

import type { SelectionOutcome } from "@pdpp/conformance-suite";
import type { PageReviewRefusal } from "./vana-ps-page.ts";

/**
 * The request a refused page review stands for: the page's own review call. Its session is the page's own, not the
 * session the client's request opened, so the route is named by its template and the headers are not claimed.
 */
export const PAGE_REVIEW_REQUEST: NonNullable<SelectionOutcome["request"]> = {
  method: "GET",
  url: "/api/pdpp-consent/:session/review",
};

/** The page's refused review answer as a Response: its status, content type and (bounded) body, unchanged. */
export function pageRefusalResponse(refused: PageReviewRefusal): Response {
  return new Response(refused.body, {
    status: refused.status,
    headers: refused.contentType ? { "content-type": refused.contentType } : {},
  });
}
