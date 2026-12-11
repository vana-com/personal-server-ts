// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The deployment's answer to Core 2777 ("The AS MAY also end a grant for a security reason"), as the suite reads it.
//
// The Personal Server never ends a grant for a security reason. `securityRevoke` (packages/core/src/pdpp/lifecycle.ts)
// is defined and has no caller outside its unit test: no route, operator command, job or hook reaches it. The other endings
// the server decides itself are not this one, and each is named in conformance/DECLARATION.md (`security-ending` row):
// the history-restore ending carries the owner's own keep or delete in the same request, and the chain-drop ending needs
// a chain entry another signer removed. The owner's on-chain revocation is signed by the owner (Account).
//
// The document is the answer the suite checks by digest; it is not a measurement, and the suite reports it as a
// declaration. It is kept as a constant so its digest does not depend on the run.

import { createHash } from "node:crypto";
import type { ApplicabilityDeclarations } from "@pdpp/conformance-suite";

export type VanaSecurityEnding = NonNullable<ApplicabilityDeclarations["securityEnding"]>;

const DOCUMENT = JSON.stringify({ "security-ending": false });

export const VANA_SECURITY_ENDING: VanaSecurityEnding = {
  supported: false,
  observedSupported: false,
  kind: "role-manifest",
  source:
    "conformance/DECLARATION.md `security-ending`: securityRevoke (packages/core/src/pdpp/lifecycle.ts) has no non-test caller; no route, operator command or job ends a grant for a security reason",
  document: DOCUMENT,
  sha256: createHash("sha256").update(DOCUMENT, "utf8").digest("hex"),
};
