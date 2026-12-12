// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Which of the owner page's requests are exchanges with the product, and the bookkeeping that names the ones a verdict
// rests on. The page may reach Account, the Personal Server, and Account by the name the browser was opened with.

import type { KeptExchange } from "@pdpp/conformance-suite";

/** A page banner alone is not an observed answer to the owner's decision. */
export function recordedOwnerDecision<Request>(
  response: { readonly body: string; readonly request: Request; readonly status: number } | undefined,
) {
  return response
    ? { kind: "answered" as const, ...response }
    : { kind: "blocked" as const, reason: "No decision reply or return to the app was observed." };
}

/** A request the page made to the product's own routes (not its scripts and styles), on an origin the page may reach. */
export function isProductRoute(url: string, productOrigins: readonly string[]): boolean {
  const parsed = URL.parse(url);
  return parsed !== null && productOrigins.includes(parsed.origin) && /^\/(?:api|pdpp)\//u.test(parsed.pathname);
}

/** The kept exchange for each page request, so the ones the verdict rests on can be named after the page has run. */
export class KeptByRequest {
  readonly #kept = new Map<unknown, KeptExchange>();

  keep(request: unknown, kept: KeptExchange | undefined): void {
    if (kept) {
      this.#kept.set(request, kept);
    }
  }

  /** The verdict rests on this request's exchange. A request that was not kept is ignored. */
  decides(request: unknown): void {
    this.#kept.get(request)?.decides();
  }
}

/** One answer the owner's grants page received for GET /api/pdpp-grants, in arrival order. */
export interface GrantsAnswer {
  readonly status: number;
  /** Undefined when the body was not read (still pending, or reading it failed). */
  readonly body?: string | undefined;
  /** The exchange kept for the verdict; undefined when no case is recording. */
  readonly kept?: KeptExchange | undefined;
}

/**
 * The grant the page rendered its entry from, and the answer that carried it, over a complete answer set (the caller
 * freezes it before the entry is read). The page renders an entry only from a 200 whose body carries a grants array
 * (Account pdpp-apps-section.tsx), so only such answers that list the grant count. The page alone cannot say which
 * answer it rendered, so the pairing is unobserved when an answer's body is unread (it may disagree), when answers
 * that count disagree about the grant, or when the chosen answer cannot be cited. Agreeing answers carry the same
 * value; the latest to arrive is the one the page rendered last, and only it is named as deciding.
 */
export function renderedGrant(answers: readonly GrantsAnswer[], grantId: string): Record<string, unknown> | undefined {
  if (answers.some((answer) => answer.body === undefined)) return undefined;
  const listing: { grant: Record<string, unknown>; kept: KeptExchange | undefined }[] = [];
  for (const answer of answers) {
    const grant = answer.status === 200 ? listedGrant(answer.body ?? "", grantId) : undefined;
    if (grant) listing.push({ grant, kept: answer.kept });
  }
  const first = JSON.stringify(listing[0]?.grant);
  if (listing.some((entry) => JSON.stringify(entry.grant) !== first)) return undefined;
  const chosen = listing.at(-1);
  if (chosen?.kept === undefined) return undefined;
  chosen.kept.decides();
  return chosen.grant;
}

/** The one entry for the grant in a grants answer; undefined when the body has no grants array or not exactly one entry. */
function listedGrant(body: string, grantId: string): Record<string, unknown> | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return undefined;
  }
  const grants = (parsed as { grants?: unknown } | null)?.grants;
  if (!Array.isArray(grants)) return undefined;
  const entries = grants.filter(
    (candidate): candidate is Record<string, unknown> =>
      typeof candidate === "object" && candidate !== null && (candidate as { grant_id?: unknown }).grant_id === grantId,
  );
  return entries.length === 1 ? entries[0] : undefined;
}
