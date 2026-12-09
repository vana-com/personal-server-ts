// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The owner's recovery review (`GET /pdpp/v1/authorize/{session}/review`) carries the statement of what recovery
// permits as one string in `recovery.statement`. The suite judges it (Core AS item 47); the kit only relays the
// text the product served on that route, unchanged, unless it exceeds a bound.

/** Longest statement relayed. Above it nothing is relayed: a clipped prefix is not the complete statement. */
export const MAX_REVIEW_STATEMENT_CHARS = 8192;

/** The statement exactly as served, or undefined when the review carries none. Never rewritten or synthesized. */
export function recoveryReviewStatement(reviewBody: unknown): string | undefined {
  if (typeof reviewBody !== "object" || reviewBody === null) return undefined;
  const recovery = (reviewBody as { recovery?: unknown }).recovery;
  if (typeof recovery !== "object" || recovery === null) return undefined;
  const statement = (recovery as { statement?: unknown }).statement;
  return typeof statement === "string" && statement.length <= MAX_REVIEW_STATEMENT_CHARS ? statement : undefined;
}

/** The `statement` member of a review, present only when the product served one. */
export function statementOf(reviewBody: unknown): { statement?: string } {
  const statement = recoveryReviewStatement(reviewBody);
  return statement === undefined ? {} : { statement };
}
