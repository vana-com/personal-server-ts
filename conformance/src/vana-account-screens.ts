// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// What Vana's owner is shown, and where. In Vana the owner reads Account's screens, not the Personal Server's JSON. A
// rule that says what the owner must be shown (endings, erasure, review of a request) is judged on a display the owner
// can reach. This module names the owner displays Account has no screen for, so a case that would judge one on the
// server's JSON stops as "not run" in an Account-entry run instead of passing on a page nobody reads.
//
// Where Account shows the server's text, a case may judge on the server's JSON. Those displays and the Account tests
// that pin them (apps/account in unity-surfaces):
//   affected set (keep/delete, neither preselected, statements, durability)
//       src/components/account-flows/pdpp-end-grants-dialog.tsx; tests pdpp-end-grants-dialog.test.tsx (AS-41)
//   erasure stage summary, statements, deletion date only from a reported receipt
//       src/components/account-flows/pdpp-grants-screen.tsx (GrantRow); tests pdpp-grants-screen.test.tsx
//   each recorded stage and each retained report's end in the form the app gave
//       same file (ErasureStages); tests pdpp-grants-screen-erasure.test.tsx
//   history statement while the history is not current, pending marks
//       same file (GrantList); tests pdpp-grants-screen.test.tsx
//   recovery review (client, source, purpose, issue date, the server's statement)
//       src/app/pdpp/authorize/pdpp-recovery-review.tsx. It shows a source by name and a date in a long form, not the
//       server's source_id and instant, so a case reads the page for it, never the server's JSON.
//
// Displays Account has no screen for:
//   decommission review (each grant's disposition stage and the warning that an undelivered deletion cannot reach the
//   client once the server stops answering). apps/account has no route, proxy or component for GET
//   /pdpp/v1/owner/decommission.

import { stop } from "@pdpp/conformance-suite";
import { entryMode } from "./vana-ltrp1.ts";

export const ACCOUNT_HAS_NO_DECOMMISSION_SCREEN =
  "The owner's decommission review (each grant's disposition stage and the warning about an undelivered deletion) on a screen Account shows. Account has no screen, route or proxy for the server's decommission review, so the owner cannot see it in Vana; the server's JSON for it is not what the owner reads.";

/**
 * Stops the case, as "not run", when this run goes through Account and Account has no screen for the display. A run
 * through the Personal Server's own routes reads the display as before.
 */
export function requireAccountScreen(display: "decommission", env: NodeJS.ProcessEnv = process.env): void {
  if (entryMode(env) === "account" && display === "decommission") {
    throw stop.control("account-screen.decommission", ACCOUNT_HAS_NO_DECOMMISSION_SCREEN);
  }
}
