// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The owner-ending members of the suite's `ownerHistory`, for the ones Vana's ordinary routes supply as served:
//
//   - `read`           the ordinary records read with the issued credential (GET /v1/streams/<stream>/records).
//   - `historyCurrency` the owner's history route (GET /pdpp/v1/owner/lifecycle/history, pdpp-auth.ts:2745), which
//                      answers `{ current: boolean, ... }`: the reply the suite reads is the server's own.
//   - `endingSurfaces` one programmatic surface: the owner's ending route (POST /pdpp/v1/owner/grants/end,
//                      packages/core/src/pdpp-http/pdpp-auth.ts:2307). It sends the choices exactly as given, so a
//                      missing, incomplete or invalid choice reaches the product, and the product's own status decides.
//
// Not supplied, each with the reason (a stop names it; nothing answers in the product's place):
//   - `view` (decommission, erasure, security) and the surface `review`: the owner routes answer in the product's own
//     field names (`grant_id`, `options`, `effect: end|record`, `stage`). The suite compares each reply with the bytes
//     on the wire (harness/http.ts matchesCapturedResponse) and reads `grantId`, `choices`, `keep` and `delete` terms,
//     so a reply rebuilt in the suite's names is never bound, and the raw reply has none of the fields the case reads.
//   - `instruction`: no route returns the stored instruction or report ledger.
//   - `securityEnd`: no owner route ends a grant for security.
//   - an interactive surface: the owner's screen is a separate app; only its HTTP backend is observable here.
//   - the ending-interface inventory: the server serves none.

import type { OwnerLifecycleHistory, PdppResponse } from "@pdpp/conformance-suite";
import { pdppRequest, requestCore, stop } from "@pdpp/conformance-suite";

const ENDING_PATH = "/pdpp/v1/owner/grants/end";
const HISTORY_PATH = "/pdpp/v1/owner/lifecycle/history";

export interface OwnerHistoryEndingOptions {
  readonly baseUrl: string;
  /** The owner's bearer, read at each use: a restart gives the server a new boot credential. */
  readonly ownerToken: () => Promise<string | null>;
  readonly stream: string;
}

export function vanaOwnerHistory(options: OwnerHistoryEndingOptions): OwnerLifecycleHistory {
  const { baseUrl, stream } = options;
  const recordsPath = `/v1/streams/${encodeURIComponent(stream)}/records`;
  const missing = (member: string, text: string) => (): Promise<never> =>
    Promise.reject(stop.control(`tokens.openOwnerLifecycle.ownerHistory.${member}`, text));
  return {
    captures: { endpoints: { read: `${baseUrl}${recordsPath}`, historyCurrency: `${baseUrl}${HISTORY_PATH}` } },
    // The owner's own read of whether the history is current. Sent as the owner; the answer is returned as served.
    historyCurrency: async (): Promise<PdppResponse> => {
      const owner = await options.ownerToken();
      if (!owner) {
        throw stop.fixture("disposable-lifecycle-owner", "An owner token for the synthetic source of the separate server");
      }
      return await pdppRequest(baseUrl, HISTORY_PATH, { token: owner });
    },
    endingSurfaces: [
      {
        kind: "programmatic",
        endpoint: `${baseUrl}${ENDING_PATH}`,
        // The scope picks the owner's own action: one named grant, or every grant of one client.
        submit: async (scope, choices): Promise<PdppResponse> => {
          const owner = await options.ownerToken();
          if (!owner) {
            throw stop.fixture("disposable-lifecycle-owner", "An owner token for the synthetic source of the separate server");
          }
          const body =
            "grantId" in scope
              ? { action: "revoke", grant_ids: [scope.grantId], dispositions: choices }
              : { action: "disconnect_client", client_id: scope.clientId, dispositions: choices };
          return await pdppRequest(baseUrl, ENDING_PATH, {
            method: "POST",
            token: owner,
            headers: { "content-type": "application/json" },
            body: JSON.stringify(body),
          });
        },
      },
    ],
    read: (grant) => requestCore(baseUrl, recordsPath, { token: grant.accessToken, query: { limit: "1" } }),
    instruction: missing(
      "instruction",
      "A route that returns the stored erasure instruction and report ledger for a grant. The server serves none."
    ),
    securityEnd: missing("securityEnd", "An owner route that ends a grant for security. The server serves none."),
    view: (view) =>
      missing(
        `view.${view}`,
        `The owner ${view} display in the suite's fixed fields. The server's owner route answers in its own field names.`
      )(),
  };
}
