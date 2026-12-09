// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Slice f32: Core records whose condition the Vana Personal Server's own source shows to be false. Each row names the
// record and the Core condition it is excused by; the suite's inapplicabilityProblem checks the condition text.

import type { DeclaredInapplicability } from "@pdpp/conformance-suite";

type Evidence = DeclaredInapplicability["evidence"];

const PS = "personal-server-ts (fe4271e1a)";

const ROW = (recordId: string, coreLine: number, condition: string, evidence: Evidence): DeclaredInapplicability =>
  ({ recordId, condition: { coreLine, condition }, evidence });

/** Core 2372: a blob redirect exists only for a resource server that answers a blob fetch with a 302. */
const BLOB_DIRECT_ONLY: Evidence = [
  {
    source: "PDPP Core spec-core.md:2372-2374",
    observation:
      "The 302 duties (Location to a signed URL, Cache-Control: no-store) bind only a resource server that answers a blob fetch with a redirect; a direct response has its own duties.",
  },
  {
    source: `${PS} packages/core/src/pdpp-http/pdpp-blobs.ts:471`,
    observation:
      "The one blob route answers `c.body(body, 200, headers)`; the file has no other response path (no 302 or Location anywhere in it).",
  },
  {
    source: `${PS} packages/core/src/pdpp-http/pdpp-blobs.ts:478-484`,
    observation:
      "placeholderSignedBlobRedirectTarget is documented as not wired into any route, and has no other caller under packages/.",
  },
];

/** Core 8.12-34 (line 2888): owner filters are a MAY. */
const NO_OWNER_FILTERS: Evidence = [
  {
    source: "PDPP Core spec-core.md:2888",
    observation:
      "Owner-token current-capability reads MAY use filter[...]; a resource server that accepts none owes none of the filter duties.",
  },
  {
    source: `${PS} packages/core/src/api/pdpp-record-query.ts:3-13,54-66`,
    observation:
      "The sole record-query parser allows only limit, order, cursor, fields, changes_since, source (and owner `view`/expand); any `filter[...]` key is refused 400 `invalid_request` (Unsupported query parameter), for list and get alike.",
  },
  {
    source: `${PS} packages/core/src/pdpp-http/pdpp-records.ts:1320-1326,1337`,
    observation:
      "The owner metadata branch states the RS implements no owner range filter or expansion and answers query: {}.",
  },
];

export const vanaF32Inapplicable: readonly DeclaredInapplicability[] = [
  ROW("8.L2373a", 2372, "Redirect response (HTTP 302)", BLOB_DIRECT_ONLY),
  ROW("8.L2374a", 2372, "Redirect response (HTTP 302)", BLOB_DIRECT_ONLY),
  ROW(
    "8.12-34",
    2234,
    "Owner-token current-capability reads MAY accept exact filters on declared top-level scalar fields and range filters explicitly declared by current serving metadata",
    NO_OWNER_FILTERS
  ),
];
