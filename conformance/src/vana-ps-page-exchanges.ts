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

/** One answer the owner's grants page received for GET /api/pdpp-grants. */
export interface GrantsAnswer {
  readonly status: number;
  readonly body: string;
  readonly kept: KeptExchange | undefined;
}

/**
 * The grant the page rendered its entry from, and the answer that carried it. The page renders an entry only from a 200
 * whose body carries a grants array (Account pdpp-apps-section.tsx), so only such answers that list the grant count.
 * When answers that count disagree about the grant, the page alone cannot say which one it rendered: unobserved. Only
 * the chosen answer is named as deciding; every other answer stays plain evidence.
 */
export function renderedGrant(answers: readonly GrantsAnswer[], grantId: string): Record<string, unknown> | undefined {
  const listing: { grant: Record<string, unknown>; kept: KeptExchange | undefined }[] = [];
  for (const answer of answers) {
    if (answer.status !== 200) continue;
    let parsed: unknown;
    try {
      parsed = JSON.parse(answer.body);
    } catch {
      continue;
    }
    const grants = (parsed as { grants?: unknown } | null)?.grants;
    if (!Array.isArray(grants)) continue;
    const grant = grants.find(
      (candidate): candidate is Record<string, unknown> =>
        typeof candidate === "object" && candidate !== null && (candidate as { grant_id?: unknown }).grant_id === grantId,
    );
    if (grant) listing.push({ grant, kept: answer.kept });
  }
  const first = JSON.stringify(listing[0]?.grant);
  if (listing.length === 0 || listing.some((entry) => JSON.stringify(entry.grant) !== first)) return undefined;
  const chosen = listing[listing.length - 1];
  chosen?.kept?.decides();
  return chosen?.grant;
}
