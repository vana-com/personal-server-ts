// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Operator control: the owner re-establishes the restored authorization history.
//
// After the launcher puts back an older copy of the store, the server finds that its history may be missing a
// terminal event and answers issuance, refresh and lifecycle writes with 503 temporarily_unavailable until the owner
// re-establishes it (Core 7.23-16). The owner does that over an ordinary route, `POST /pdpp/v1/owner/lifecycle/reestablish`.
// This member is that call and nothing else: it passes the case's dispositions through and reports only whether the
// server says its history is current again. It does not read grants, tokens or records, and it answers for nothing:
// every verdict rests on what the server says over its other routes afterwards.

import { pdppRequest } from "@pdpp/conformance-suite";

type Disposition = "keep" | "delete";

export interface ReestablishDeps {
  readonly baseUrl: string;
  /** Read at each use: a restart gives the server a new boot credential, so a token cached here would be stale. */
  readonly ownerToken: () => Promise<string | null>;
}

export interface ReestablishMember {
  readonly reestablishAfterRestore: (
    dispositions: Readonly<Record<string, Disposition>>,
    otherwise: Disposition
  ) => Promise<{ readonly acknowledged: boolean; readonly status: number }>;
}

/**
 * `reestablishAfterRestore`. Acknowledged only when the server answers 200 and says `current: true`. Any other
 * answer, or no owner token, is "not acknowledged"; the suite then stops the case as Not run and decides nothing.
 */
export function reestablishAfterRestore(deps: ReestablishDeps): ReestablishMember {
  return {
    reestablishAfterRestore: async (dispositions, otherwise) => {
      const owner = await deps.ownerToken();
      if (!owner) return { acknowledged: false, status: 0 };
      const reply = await pdppRequest(deps.baseUrl, "/pdpp/v1/owner/lifecycle/reestablish", {
        method: "POST",
        token: owner,
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ dispositions, disposition: otherwise }),
      });
      const body = typeof reply.json === "object" && reply.json !== null ? (reply.json as Record<string, unknown>) : {};
      return { acknowledged: reply.status === 200 && body.current === true, status: reply.status };
    },
  };
}
