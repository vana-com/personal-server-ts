// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Slice f03 of the conformance measurement: review wording used by the retention cases.
//
//   disclosureTemplate wording (AS-45, AS-56) one sentence the final review prints that states none of the scored
//                              facets: "The app's stated retention limit, if any, bounds all of this."
//                              (packages/core/src/pdpp/held-data-statements.ts:71). Without it the case reads every
//                              review as carrying untested wording. It is listed as wording that conveys no duration
//                              or action, so a review that drops the real retention sentence still fails.

import type { SelectionFixture } from "@pdpp/conformance-suite";

const BOUNDS_SENTENCE = "The app's stated retention limit, if any, bounds all of this.";

export function withBoundsSentenceWording(
  fixture: () => Promise<SelectionFixture | null>
): () => Promise<SelectionFixture | null> {
  return async () => {
    const base = await fixture();
    const template = base?.disclosureTemplate;
    if (!(base && template)) {
      return base;
    }
    const known = template.omissionSafe?.["retention-limit-bounds"] ?? [];
    return {
      ...base,
      disclosureTemplate: {
        ...template,
        omissionSafe: {
          ...template.omissionSafe,
          "retention-limit-bounds": known.includes(BOUNDS_SENTENCE) ? known : [...known, BOUNDS_SENTENCE],
        },
      },
    };
  };
}
