// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// What an adapter call throws when it cannot reach a verdict, in the suite's v3 vocabulary: a typed stop (an unbound
// control, a missing run input or fixture) or the product's own answer passed through. The suite decides what an
// answer means; these predicates check only which of the two the adapter handed over.

import { CaseStop, ProductAnswer } from "@pdpp/conformance-suite";

/** A stop with this reason code, for example `control:owner-review.expiry`. A key-less prefix matches any key. */
export const stoppedWith =
  (code: string) =>
  (error: unknown): boolean =>
    error instanceof CaseStop &&
    (error.outcome.reason.code === code || (code.endsWith(":") && error.outcome.reason.code.startsWith(code)));

/** The product's answer to this adapter member, passed through unchanged, with its status when given. */
export const answeredBy =
  (member: string, status?: number) =>
  (error: unknown): boolean =>
    error instanceof ProductAnswer && error.member === member && (status === undefined || error.status === status);

/** Any stop or passed-through answer: the adapter did not turn a refusal into a missing input or a failure. */
export const stopped = (error: unknown): boolean => error instanceof CaseStop || error instanceof ProductAnswer;
