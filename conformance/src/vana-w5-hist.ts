// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The owner-history member of the suite's owner-lifecycle fixture, for the launcher's disposable Personal Server.
//
// The suite binds each owner readback to the exact wire reply of one URL and decodes it in its own JSON projection
// (`{ grants: [{ grantId, stage, ... }] }` for a display, `{ grantId, instruction, firstReturnedAt, reports }` for a
// stored instruction). The server's owner routes answer in the product's own wire shape and the contract forbids
// rebuilding one reply from another, so this member supplies the one readback the server serves in a shape the suite
// reads directly (the ordinary records read) and names the exact missing route for each readback it cannot serve.
//
// What the owner is shown, and where (the owner's own routes, packages/core/src/pdpp-http/pdpp-auth.ts):
//   GET  /pdpp/v1/grants                    :2089  per grant `lifecycle` (ErasureOwnerView, packages/core/src/pdpp/lifecycle.ts:179)
//                                                  and `history`: stage, instruction id, requested/effective/stop-use-by,
//                                                  sent (first return), receipt, completion, exceptions, deletion_due_by
//   GET  /pdpp/v1/owner/grants/affected     :2242  the affected set with keep/delete statements and `preselected: null`
//   POST /pdpp/v1/owner/grants/end          :2307  owner ending; POST .../erasure :2394 erasure request
//   GET  /pdpp/v1/owner/decommission        :2439  decommission view
//   GET  /pdpp/v1/owner/lifecycle/history   :2591  history currency and pending/unapplied actions only
// None of them answers in the suite's projection, and none returns the stored report ledger (reports with their
// reported and recorded times).

import type { OwnerLifecycleHistory } from "@pdpp/conformance-suite";
import { requestCore, stop } from "@pdpp/conformance-suite";

const ROUTES =
  "The server shows the owner this at GET /pdpp/v1/grants (packages/core/src/pdpp-http/pdpp-auth.ts:2089, ErasureOwnerView in packages/core/src/pdpp/lifecycle.ts:179) in the product's own wire shape (snake_case grant_id, lifecycle.erasure.stages); the suite reads only its own projection from the exact reply of a configured route, and the kit may not rebuild one reply from another.";

export interface VanaOwnerHistoryConfig {
  readonly baseUrl: string;
  readonly stream: string;
}

/** The owner-history readback the launcher's server can serve in the suite's own reading. */
export function vanaOwnerHistory(config: VanaOwnerHistoryConfig): OwnerLifecycleHistory {
  const recordsPath = `/v1/streams/${encodeURIComponent(config.stream)}/records`;
  return {
    captures: {
      // Timestamps are ISO strings to the millisecond, and the server and the suite read one launcher-driven clock.
      clockUncertaintyMs: 1,
      endpoints: { read: `${config.baseUrl}${recordsPath}` },
    },
    // The owner's endings are POST /pdpp/v1/owner/grants/end and /erasure; their replies are `{ result: { complete,
    // grants: [{ grant_id, state }] } }`, not the suite's `{ complete, grants: [{ grantId, stage }] }`.
    endingSurfaces: [],
    instruction: () => {
      throw stop.control(
        "tokens.openOwnerLifecycle.ownerHistory.instruction",
        `The stored instruction and report ledger as { grantId, instruction, firstReturnedAt, reports } from one configured route. ${ROUTES} No route returns the report ledger.`
      );
    },
    // The ordinary records read, as the suite's own reading of the exact wire reply.
    read: (grant) => requestCore(config.baseUrl, recordsPath, { token: grant.accessToken, query: { limit: "1" } }),
    securityEnd: () => {
      throw stop.control(
        "tokens.openOwnerLifecycle.ownerHistory.securityEnd",
        "An owner route that ends a grant for a security reason. The server serves none (owner routes: grants/end revoke|narrowing|disconnect_client, grants/erasure, lifecycle/disable-tokens)."
      );
    },
    view: (view) => {
      throw stop.control(
        `tokens.openOwnerLifecycle.ownerHistory.view.${view}`,
        `The owner's ${view} display as { grants: [{ grantId, stage, ... }] } from one configured route. ${ROUTES}`
      );
    },
  };
}
