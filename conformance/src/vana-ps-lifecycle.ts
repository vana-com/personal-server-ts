// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The lifecycle fixtures this Personal Server cannot open, and the reason for each, stated where the suite reads it.
//
// Two suite members open a disposable deployment whose clock the suite drives:
//
//   - `lifecycleDeployment.open(time)` opens it at 2026-07-01T00:00Z and then moves it forward by hours and days.
//   - `tokens.openOwnerLifecycle()` opens one with a controllable test clock and the owner's history read back
//     through the suite's own JSON projection.
//
// This server has neither. Its token service and lifecycle service take a clock only from code
// (`PdppTokenService` and `LifecycleService` options), and `createServer` passes none, so no configuration
// value sets one. The only time it has is the system clock. Running the cases against the system clock would
// make every comparison with a suite-chosen time (`ended_at` equal to the instant the suite named) read as a
// failure of the server, which is a failure of the adapter. These fixtures therefore refuse to open, naming the
// member that is missing. They never open a fixture that would answer on another clock.
//
// The routes the server does serve for these operations are bound where a case can reach them without a clock:
// the revocation endpoints in the tokens family and the owner routes in the selection fixture. The owner routes
// (`/pdpp/v1/grants`, `/owner/grants/affected`, `/owner/grants/end`, `/owner/grants/erasure`,
// `/owner/decommission`, `/owner/lifecycle/*`) answer in the product's own wire shape; the suite's
// `ownerHistory` is a different JSON projection and the contract forbids rebuilding it from another reply.

import type { LifecycleDeployment } from "@pdpp/conformance-suite";
import { stop } from "@pdpp/conformance-suite";

const CLOCK =
  "A disposable deployment whose clock the suite sets and advances. This Personal Server reads the system clock: its token and lifecycle services take a clock only from code, and createServer passes none, so no configuration value sets one.";

/** The lifecycle deployment this server can declare: its surfaces and failure domains, and no open fixture. */
export function vanaLifecycleDeployment(): LifecycleDeployment {
  return {
    adapterId: "vana-personal-server",
    operationSurfaces: [
      "POST /pdpp/v1/grant-lifecycle",
      "POST /pdpp/v1/token/revoke",
      "POST /pdpp/v1/revoke",
      "POST /pdpp/v1/owner/grants/end",
      "POST /pdpp/v1/owner/grants/erasure",
      "POST /pdpp/v1/owner/lifecycle/disable-tokens",
      "POST /pdpp/v1/owner/lifecycle/reestablish",
    ],
    storageSurfaces: [],
    failureDomains: ["Personal Server process", "authorization history store (pdpp-auth.db)"],
    open: () => {
      throw stop.control("lifecycleDeployment.open.advanceTo", CLOCK);
    },
  };
}

/** `tokens.openOwnerLifecycle`: refuses with the missing member named. */
export function openVanaOwnerLifecycle(): never {
  throw stop.control(
    "tokens.openOwnerLifecycle.ownerHistory",
    `${CLOCK} It also serves no owner-history readback in the suite's projection: its owner routes answer in the product's own wire shape, and it has no route for a security ending or for the stored instruction history.`
  );
}
