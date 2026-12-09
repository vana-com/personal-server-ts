// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Core conditions Vana's authorization server and resource server show to be false, so the duties that depend on
// them are Not applicable rather than Not run. Each entry names the record, the Core line and condition the
// suite planned for it, and two sources: the Core line that makes the feature optional, and the product code (or
// the kit's own worksheet answer) that shows Vana does not offer it. A declaration fills only a record no case
// observed; an observed Pass, Fail or Not applicable stands (suite declared-outcomes.ts).
//
// What is NOT declared here, and why:
//   AS-46a (security revocation)   The suite plans it as an unconditional duty, so it cannot be excused
//                                  (declared-outcomes.ts inapplicabilityProblem). Reported as a suite defect.
//   6.R1032-1 (positive trust)     Vana does hold a positive trust signal, verified domain control
//                                  (packages/core/src/pdpp/client-metadata.ts:148), so the condition is true.
//   RS-11b (continuation binding)  Unconditional in the suite, and Vana does bind cursors to the contract.
//   Legacy AS-23/*, AS-7/positive-registry-trust-is-visible and RS-11/incompatible-list, RS-11/optional-response
//   cases decide no record, so no declaration reaches them.

import type { DeclaredInapplicability } from "@pdpp/conformance-suite";

type Evidence = DeclaredInapplicability["evidence"];

const PS = "personal-server-ts (fe4271e1a)";

/** Core 1453: "An AS that does not support representative approval never issues a grant with `grantors`." */
const REPRESENTATIVE_APPROVAL: Evidence = [
  {
    source: "PDPP Core spec-core.md:1453",
    observation:
      "An authorization server that does not support representative approval never issues a grant with `grantors`, so the duties of an AS that issues one do not arise.",
  },
  {
    source: `${PS} packages/core/src/pdpp/types.ts:269-294`,
    observation:
      "The Grant record the authorization server issues has no `grantors` member; no source under packages/core/src or packages/server/src mentions `grantors`.",
  },
  {
    source: "conformance/vana-personal-server.target.json:194",
    observation: "The worksheet answers `representative-approval` No (source: explicit).",
  },
];

/** Core 2482, 2492 and the worksheet: one contract, `0.1`, so there is no other contract to select or reject. */
const SINGLE_HTTP_CONTRACT: Evidence = [
  {
    source: "PDPP Core spec-core.md:2482-2492",
    observation:
      "Selecting between HTTP contracts and rejecting a cursor used under another contract arise only for a resource server that serves more than one contract.",
  },
  {
    source: `${PS} packages/core/src/pdpp-version.ts:22-26`,
    observation:
      "SUPPORTED_PDPP_VERSIONS is [PDPP_VERSION], the single contract `0.1` (\"Exactly one in v0.1.0\"); any other PDPP-Version value is refused with unsupported_version.",
  },
  {
    source: "conformance/vana-personal-server.target.json:202",
    observation: "The worksheet answers `multiple-http-contracts` No (source: explicit).",
  },
];

/** Core 1122 and AS item 14: an AS shows a processing stop time only for a processing permission it implements. */
const NO_PROCESSING_PERMISSION: Evidence = [
  {
    source: "PDPP Core spec-core.md:1812-1822",
    observation:
      "The duty concerns the time by which processing stops that the AS shows the owner, so it arises only for an AS that supports a processing permission.",
  },
  {
    source:
      `${PS}, the assessed product pin (conformance/suite.env:10), packages/core/src/pdpp-http/pdpp-auth.ts:491-495 (discovery) ` +
      "and packages/core/src/pdpp/public-validation.ts:62-68 (the list) and 430-447 (validation)",
    observation:
      "At that pin, discovery publishes pdpp_processing_permissions_supported from SUPPORTED_PROCESSING_PERMISSIONS (pdpp-auth.ts:491-495), which is the empty list (public-validation.ts:62-68), and validation refuses any processing permission not in that list as unsupported (public-validation.ts:430-447). So the AS supports no processing permission and shows the owner no processing stop time. These lines are those of the pin, not of the kit's branch head.",
  },
  {
    source: "conformance/vana-personal-server.target.json:196",
    observation: "The worksheet answers `processing-permissions` No (source: explicit).",
  },
];

const ROW = (recordId: string, coreLine: number, condition: string, evidence: Evidence): DeclaredInapplicability => ({
  recordId,
  condition: { coreLine, condition },
  evidence,
});

const GRANTORS = "An authorization server that issues a grant with `grantors`";
const REPRESENTATIVES = "when representatives approved on the subject's behalf";

/** The conditions below are the record's own, word for word; the suite refuses a declaration that differs. */
export const vanaInapplicable: readonly DeclaredInapplicability[] = [
  ROW("6.12-2", 1216, "For representative approval", REPRESENTATIVE_APPROVAL),
  ROW("7.5-1a", 1443, GRANTORS, REPRESENTATIVE_APPROVAL),
  ROW(
    "7.5-1b",
    1446,
    "before showing a prospective grantor any subject-specific information or accepting their approval",
    REPRESENTATIVE_APPROVAL
  ),
  ROW("7.5-1c", 1446, "when verification fails", REPRESENTATIVE_APPROVAL),
  ROW("7.5-1d", 1443, GRANTORS, REPRESENTATIVE_APPROVAL),
  ROW("7.5-1e", 1443, GRANTORS, REPRESENTATIVE_APPROVAL),
  ROW("7.5-1f", 1443, GRANTORS, REPRESENTATIVE_APPROVAL),
  ROW("7-1390-5", 1390, REPRESENTATIVES, REPRESENTATIVE_APPROVAL),
  ROW("7-1390-8", 1390, REPRESENTATIVES, REPRESENTATIVE_APPROVAL),
  ROW("7-1390-9", 1390, REPRESENTATIVES, REPRESENTATIVE_APPROVAL),
  ROW("7-1390-10", 1390, REPRESENTATIVES, REPRESENTATIVE_APPROVAL),
  ROW("7-1390-11", 1390, REPRESENTATIVES, REPRESENTATIVE_APPROVAL),
  ROW("AS-23a", 2539, "Issues a grant with `grantors`", REPRESENTATIVE_APPROVAL),
  ROW("AS-23b", 2539, "each representative", REPRESENTATIVE_APPROVAL),
  ROW("AS-23c", 2539, "each identity and capacity", REPRESENTATIVE_APPROVAL),
  ROW("7-1822-0", 1822, "Once the AS shows the owner a time by which processing stops", NO_PROCESSING_PERMISSION),
  ROW(
    "8.17-8",
    2482,
    "merely because a later document or another HTTP contract becomes available",
    SINGLE_HTTP_CONTRACT
  ),
  ROW("8.17-18", 2492, "use under another contract", SINGLE_HTTP_CONTRACT),
];
