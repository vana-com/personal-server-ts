// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The Personal Server's owner and operator routes that the suite sends, as data (owner-routes.parameters.json): the owner's
// record of what a grant approved, the operator's security ending, and where each fact sits in the answers the owner's
// own routes give (the suite's `ownerLifecycleView` decoders). The paths come from the server's own types:
// ErasureOwnerView and OwnerGrantLifecycleView (packages/core/src/pdpp/lifecycle.ts:179-229), AffectedGrant (:144) and
// OwnerActionResult (:166); the handlers are GET /grants (pdpp-auth.ts:2089), GET /owner/grants/affected (:2242),
// GET /owner/decommission (:2440, every grant whose held data may remain, with its disposition stage) and
// POST /owner/grants/end (:2307, replying `{ result: OwnerActionResult }`).

import { readFileSync } from "node:fs";
import type { KitRun, PdppResponse } from "@pdpp/conformance-suite";
import { approvalLinkFromKit, ownerEndingsFromKit } from "@pdpp/conformance-suite";
import { viaServerRoute, WHY } from "./vana-owner-action-path.ts";

export const SECURITY_ENDING_PATH = "/pdpp/security-endings";
const DECOMMISSION_PATH = "/pdpp/v1/owner/decommission";

const PARAMETERS: KitRun["parameters"] = JSON.parse(readFileSync(new URL("../owner-routes.parameters.json", import.meta.url), "utf8"));

/** The routes above on one server, with the credentials of the moment (each `${NAME}` in the file is read from `secrets`). */
export function ownerRoutesRun(baseUrl: string, secrets: { readonly OWNER_TOKEN?: string; readonly OPERATOR_TOKEN?: string }): KitRun {
  return {
    bases: { as: baseUrl },
    multiInstance: false,
    parameters: PARAMETERS,
    secrets: Object.fromEntries(Object.entries(secrets).filter((entry): entry is [string, string] => entry[1] !== undefined)),
  };
}

/** `selectionFixture.approvalLink`: the suite reads the owner's record of one grant with an owner token minted for each read. */
export function approvalLinkOf(baseUrl: string, ownerBearer: () => Promise<string>) {
  // The file declares `grantConsent`, so the suite gives a reader.
  return approvalLinkFromKit(ownerRoutesRun(baseUrl, {}), async () => ownerRoutesRun(baseUrl, { OWNER_TOKEN: await ownerBearer() })) as NonNullable<
    ReturnType<typeof approvalLinkFromKit>
  >;
}

/** The operator's security ending of one grant, sent by the suite with the operator's credential. */
export function operatorSecurityEnd(baseUrl: string, operatorToken: string) {
  const send = ownerEndingsFromKit(ownerRoutesRun(baseUrl, { OPERATOR_TOKEN: operatorToken })).securityEnd;
  return (grantId: string, reason: string): Promise<PdppResponse> =>
    // The operator acts, with no owner present: the ledger names it as the operator's route, never a screen action.
    viaServerRoute(
      { action: "operator", route: `POST ${SECURITY_ENDING_PATH}`, site: "vana-owner-routes.operatorSecurityEnd", grants: 1, why: WHY.operator },
      () => (send as NonNullable<typeof send>)(grantId, reason)
    );
}

/** The decoders for the owner's own views on one server; Account entry reads the decommission review at Account's address. */
export function ownerViewDeclarations(baseUrl: string, decommissionUrl?: string) {
  const views = ownerEndingsFromKit(ownerRoutesRun(baseUrl, {})).ownerLifecycleView ?? [];
  return decommissionUrl === undefined ? views : views.map((view) => (view.url === `${baseUrl}${DECOMMISSION_PATH}` ? { ...view, url: decommissionUrl } : view));
}
