// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// What the owner is shown when ending or narrowing a grant, read from the routes the owner's own app reads.
//
// Two members use it: the authorization family's `narrowing(grantId)` (the review before the owner's final choice)
// and the token family's `observeOwnerErasureConfirmation` (what the owner sees after choosing delete). Both only
// read what the server answers; the choice itself is the kit's existing owner ending (POST /pdpp/v1/revoke).
// Nothing here writes the text the owner sees, and a reply the server does not give leaves the member returning null.

import { ProductAnswer } from "@pdpp/conformance-suite";

type Json = Record<string, unknown>;
const object = (value: unknown): Json =>
  typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : {};
const strings = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === "string" && entry.trim().length > 0) : [];

/** What the owner's ending routes need from the kit's wiring: the server, an owner token per source, and the ending itself. */
export interface OwnerEndingRoutes {
  readonly baseUrl: string;
  readonly end: (grantId: string, disposition: "keep" | "delete", servedBy?: string) => Promise<void>;
  readonly http: typeof fetch;
  /** The owner's bearer for one source; the server scopes an owner token to one source. */
  readonly ownerFor: (sourceId: string) => Promise<string>;
  /** The sources to try, the deployment's own first. */
  readonly sources: () => readonly string[];
}

/** One GET with the owner's token for each source until the server serves the grant (it answers another source's grant 403 or 404). */
async function ownerRead(routes: OwnerEndingRoutes, path: string, name: string) {
  let last: { status: number; body: unknown } = { status: 0, body: undefined };
  for (const sourceId of routes.sources()) {
    // biome-ignore lint/performance/noAwaitInLoops: the next source is tried only when this one's token is not served
    const owner = await routes.ownerFor(sourceId);
    const response = await routes.http(`${routes.baseUrl}${path}`, { headers: { authorization: `Bearer ${owner}` } });
    const body = (await response.json().catch(() => undefined)) as unknown;
    if (response.ok) {
      return { status: response.status, body, source: sourceId };
    }
    last = { status: response.status, body };
    if (response.status !== 403 && response.status !== 404) {
      break;
    }
  }
  // The server's own refusal, passed through unchanged.
  throw new ProductAnswer(name, { status: last.status, body: last.body, request: { method: "GET", url: `${routes.baseUrl}${path}` } });
}

/**
 * The owner's review for narrowing one grant, before the final choice (GET /pdpp/v1/owner/grants/affected?action=narrowing).
 * `keep` and `delete` are the statements the server gives for each option, in the order it gives them; `preselected` is
 * what the server preselects (Core says neither). Returns null when the reply carries no entry for the grant or no text
 * for an option, so a review the owner was not shown is never filled in by the kit.
 */
export function vanaNarrowing(routes: OwnerEndingRoutes) {
  return async (grantId: string) => {
    const query = new URLSearchParams({ action: "narrowing", grant_id: grantId });
    const answer = await ownerRead(routes, `/pdpp/v1/owner/grants/affected?${query.toString()}`, "ownerReview");
    const entry = object(
      (Array.isArray(object(answer.body).grants) ? (object(answer.body).grants as unknown[]) : []).find(
        (grant) => object(grant).grant_id === grantId
      )
    );
    const options = object(entry.options);
    const keepOption = object(options.keep);
    const keep = [keepOption.surviving_use, keepOption.retention_limit]
      .filter((line): line is string => typeof line === "string" && line.trim().length > 0)
      .join("\n");
    const remove = strings(object(options.delete).statements).join("\n");
    if (keep.length === 0 || remove.length === 0) {
      return null;
    }
    return {
      keep,
      delete: remove,
      // The read state this view states for the grant (the server's `read_state`), so the case need not observe it twice.
      readState: typeof entry.read_state === "string" ? entry.read_state : null,
      preselected: (entry.preselected === "keep" || entry.preselected === "delete" ? entry.preselected : null) as
        | "keep"
        | "delete"
        | null,
      // The ending uses the token of the source whose owner route served this grant's review (a 200 on this read).
      finish: (disposition: "keep" | "delete") => routes.end(grantId, disposition, answer.source),
    };
  };
}

/**
 * The delete statements the owner's grant view carries once the owner has chosen delete (GET /pdpp/v1/grants,
 * the grant's lifecycle.erasure.statements), read for the two things Core asks the confirmation to separate: the
 * duties the app takes on, and that they are not proof the app deleted anything. Each boolean is read from the
 * reply's own sentences; a reply with no statements for the grant is not read (null).
 */
export function vanaErasureConfirmation(routes: OwnerEndingRoutes) {
  return async (grantId: string) => {
    const answer = await ownerRead(routes, "/pdpp/v1/grants", "ownerReview");
    const grants = Array.isArray(object(answer.body).grants) ? (object(answer.body).grants as unknown[]) : [];
    const entry = object(grants.find((grant) => object(grant).grant_id === grantId));
    const statements = strings(object(object(entry.lifecycle).erasure).statements);
    if (statements.length === 0) {
      return null;
    }
    return {
      clientDutiesShown: statements.some((line) => /\b(?:the app|it) must (?:stop using|delete)\b/iu.test(line)),
      remoteDeletionUnproven: statements.some((line) => /\bnot proof of remote deletion\b/iu.test(line)),
    };
  };
}

/**
 * The receipt stage the owner's grant view shows for a grant's erasure instruction (GET /pdpp/v1/grants, the grant's
 * lifecycle.erasure): its latest stage, the receipt time the client reported, and the deletion date. Only what the
 * server's own reply carries is read; a reply with no erasure entry for the grant is not read (null). The case wraps
 * this read in `decidingRun`, so it is kept as an exchange the verdict rests on.
 */
export function vanaOwnerReceiptView(routes: OwnerEndingRoutes) {
  return async (grantId: string) => {
    const answer = await ownerRead(routes, "/pdpp/v1/grants", "ownerReview");
    const grants = Array.isArray(object(answer.body).grants) ? (object(answer.body).grants as unknown[]) : [];
    const erasure = object(object(object(grants.find((grant) => object(grant).grant_id === grantId)).lifecycle).erasure);
    const stage = typeof erasure.latest_stage === "string" ? erasure.latest_stage.replaceAll("_", "-") : undefined;
    if (stage === undefined) {
      return null;
    }
    const time = (value: unknown): number | undefined => {
      const at = typeof value === "string" ? Date.parse(value) : Number.NaN;
      return Number.isFinite(at) ? at : undefined;
    };
    const receiptAt = time(object(object(erasure.stages).receipt_reported).reported_at);
    const deletionDate = time(erasure.deletion_due_by);
    return {
      stage,
      ...(receiptAt !== undefined && { receiptAt }),
      ...(deletionDate !== undefined && { deletionDate }),
    };
  };
}
