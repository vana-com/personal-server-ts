// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The Personal Server's processing-profile inventory (Core 1144-1146, 1486-1497, 2682): the processing permissions
// its authorization server can put in a grant, and so the processing authority it can issue. It is empty. The suite
// does not compare this inventory with the server's live metadata: it records the source text and its SHA-256 as the
// claim, and reports the C7 processing procedures Not applicable on it only with a reviewed finding
// (section9-scenarios.ts procedureOutcome). The test beside this file checks a part of the source text: that the supported
// list is still declared empty and advertised as is, and that, in its walk of packages/*/src, only public-validation.ts,
// pdpp-auth.ts and types.ts name processing_permissions and only held-data-statements.ts names the owner-statement
// input. It does not check the line numbers or the admission refusal. The reviewer's finding carries the run's
// observed pdpp_processing_permissions_supported.
//
// Where the product settles it, in packages/ at the commit named in the source:
// - The supported set is the empty list (packages/core/src/pdpp/public-validation.ts:61-69).
// - Discovery advertises exactly that list as pdpp_processing_permissions_supported
//   (packages/core/src/pdpp-http/pdpp-auth.ts:646-650).
// - Admission refuses any processing_permissions value outside that list (public-validation.ts:415-436), so no detail
//   that requests a permission reaches approval.
// - No grant, token or route carries processing permissions. Outside that validator and the grant type
//   (packages/core/src/pdpp/types.ts:200), the only other mentions are the advertisement and its re-export
//   (pdpp-auth.ts:90, 648-649; packages/core/src/pdpp/index.ts:61) and an owner-statement input that is always
//   empty because no caller passes it (packages/core/src/pdpp/held-data-statements.ts:29-30, read at 51, 88, 112).

import type { ProcessingSupportEvidence } from "@pdpp/conformance-suite";

export const VANA_PROCESSING_SUPPORT: ProcessingSupportEvidence = {
  profiles: [],
  source:
    "Vana Personal Server packages at 0c65c4bfc: SUPPORTED_PROCESSING_PERMISSIONS = [] " +
    "(packages/core/src/pdpp/public-validation.ts:61-69), advertised as pdpp_processing_permissions_supported " +
    "(packages/core/src/pdpp-http/pdpp-auth.ts:646-650), every other value refused at admission " +
    "(public-validation.ts:415-436); no grant, token or route carries it: the only other mentions are the grant type " +
    "(types.ts:200), the advertisement and its re-export (pdpp-auth.ts:90, 648-649; pdpp/index.ts:61) and an " +
    "always-empty owner-statement input that no caller passes (held-data-statements.ts:29-30, read at 51, 88, 112).",
};
