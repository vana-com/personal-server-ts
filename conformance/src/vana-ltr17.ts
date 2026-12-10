// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Two members the suite asked for and the kit did not hand it, both read from what the product answered:
//
//   selectionFixture.submit(...).choose   when the owner's review of a client's request answers 400 or 422 (the server
//                                         refusing the request after sign-in), the choose step reports that refusal as
//                                         the owner's decision instead of throwing it away. The suite then judges the
//                                         product's own refusal (its code and where it came from), as for any variant.
//   authorization.reviewNarrowingDisclosure (Core 1530) reads the owner-visible keep and delete text the narrowing
//                                         review served. It answers true when the text states each effect Core
//                                         requires, and null (not reviewed) otherwise. It never answers false: the
//                                         wording is free, so a text it cannot match is left to a human reader.

import type { FamilyAdapters, SelectionFixture } from "@pdpp/conformance-suite";
import { decidingRun, ProductAnswer } from "@pdpp/conformance-suite";

type Fixture = () => Promise<SelectionFixture | null>;

/** The product's refusal of the request at the owner's review (HTTP 400 or 422 with an error code), as a decision. */
function reviewRefusal(error: unknown) {
  if (
    error instanceof ProductAnswer &&
    error.member === "authorization.review" &&
    (error.status === 400 || error.status === 422) &&
    error.errorCode !== undefined
  ) {
    return {
      refusal: { outcome: { status: error.status, errorCode: error.errorCode, body: { error: error.errorCode } } },
    };
  }
  return undefined;
}

export function withOwnerReviewRefusal(make: Fixture): Fixture {
  return async () => {
    const base = await make();
    if (!base) {
      return base;
    }
    return {
      ...base,
      submit: async (details, options) => {
        const staged = await base.submit(details, options);
        const choose = staged?.choose;
        if (!(staged && choose)) {
          return staged;
        }
        return {
          ...staged,
          choose: async (choice) => {
            try {
              return await decidingRun(() => choose(choice));
            } catch (error) {
              const refusal = reviewRefusal(error);
              if (refusal) {
                return refusal;
              }
              throw error;
            }
          },
        };
      },
    };
  };
}

/** Core 1530: delete says the client deletes its copy from the old grant, subject to the exclusions. */
const DELETE_EFFECT = [/\bdelete\b/iu, /\bcopy\b/iu, /\bold grant\b/iu, /\bexclusions?\b/iu];
/** Core 1530: keep says the existing copy stays usable under the old grant's terms, including data the new grant leaves out. */
const KEEP_EFFECT = [/\bkeep\b/iu, /\busable\b/iu, /\bold grant/iu, /\bnew grant does not cover\b/iu];

export function narrowingDisclosureReview(option: "keep" | "delete", rendered: string): boolean | null {
  const required = option === "delete" ? DELETE_EFFECT : KEEP_EFFECT;
  return required.every((pattern) => pattern.test(rendered)) ? true : null;
}

export function withNarrowingDisclosureReview(families: Partial<FamilyAdapters>): Partial<FamilyAdapters> {
  const authorization = families.authorization;
  if (!authorization) {
    return families;
  }
  // A copy that keeps every member of the family as it is, accessors included (some are read lazily), and adds the review.
  const reviewed = Object.defineProperties(
    {},
    {
      ...Object.getOwnPropertyDescriptors(authorization),
      reviewNarrowingDisclosure: {
        configurable: true,
        enumerable: true,
        value: (_grantId: string, option: "keep" | "delete", rendered: string) =>
          Promise.resolve(narrowingDisclosureReview(option, rendered)),
        writable: true,
      },
    }
  ) as NonNullable<Partial<FamilyAdapters>["authorization"]>;
  return { ...families, authorization: reviewed };
}
