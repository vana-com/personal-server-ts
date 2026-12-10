// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Wave-3 tail 2: the erasure instruction record, read from the owner's own grant list.
//
// `erasureEvidence.instruction(grantId)` is the persisted record of one erasure instruction: when it was accepted,
// first returned, receipted, completed, and which exceptions were reported. The Personal Server serves that record
// on the owner's ordinary list (`GET /pdpp/v1/grants`, grant `lifecycle.erasure.stages`; built by `erasureView` in
// packages/core/src/pdpp/lifecycle.ts). Nothing here is answered by the kit: each value is read from that reply.
//
// The other members of the tail-2 list stay unsupplied on purpose (see the report): each needs a fault, a crash, a
// frozen replica, a lost history or a compaction step that no ordinary route of the server performs.

import type { LifecycleFixture, PdppResponse } from "@pdpp/conformance-suite";
import { ProductAnswer } from "@pdpp/conformance-suite";

type ErasureEvidence = NonNullable<LifecycleFixture["erasureEvidence"]>;
type Instruction = NonNullable<Awaited<ReturnType<ErasureEvidence["instruction"]>>>;

function object(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null ? (value as Record<string, unknown>) : {};
}

const list = (value: unknown): readonly Record<string, unknown>[] => (Array.isArray(value) ? value.map(object) : []);

const ms = (value: unknown): number | undefined => {
  const time = typeof value === "string" ? Date.parse(value) : Number.NaN;
  return Number.isFinite(time) ? time : undefined;
};

/** The `retained_until` text the owner is shown: a date, `event:<text>` or `unknown`. */
function retainedUntilText(value: unknown): string | undefined {
  const { kind, value: text } = object(value);
  if (kind === "unknown") return "unknown";
  if (kind === "event" && typeof text === "string") return `event:${text}`;
  return kind === "date" && typeof text === "string" ? text : undefined;
}

/**
 * The instruction record of a grant, as the owner's grant list reports it. `ownerGet` is the owner-authenticated
 * GET of the disposable server. A non-200 list is the product's answer and is returned as such; a grant with no
 * erasure instruction reads as no record.
 */
export function vanaErasureEvidence(ownerGet: (path: string) => Promise<PdppResponse>): ErasureEvidence {
  return {
    instruction: async (grantId): Promise<Instruction | null> => {
      const listing = await ownerGet("/pdpp/v1/grants");
      if (listing.status !== 200) {
        throw new ProductAnswer("erasureEvidence.instruction", {
          status: listing.status,
          body: listing.json,
          headers: listing.headers,
          request: { method: listing.evidence.request.method, url: listing.evidence.request.url },
        });
      }
      const grant = list(object(listing.json).grants).find((row) => row.grant_id === grantId);
      const stages = object(object(object(grant?.lifecycle).erasure).stages);
      const acceptedAt = ms(stages.requested_at);
      if (acceptedAt === undefined) return null;
      const firstReturnedAt = ms(stages.sent_at);
      const receiptAt = ms(object(stages.receipt_reported).reported_at);
      const completedAt = ms(object(stages.completion_reported).reported_at);
      const exceptions = list(stages.exceptions).flatMap((exception) => {
        const retainedUntil = retainedUntilText(exception.retained_until);
        const reportedAt = ms(exception.reported_at);
        return retainedUntil === undefined || reportedAt === undefined
          ? []
          : [
              {
                retainedUntil,
                reportedAt,
                ...(typeof exception.retention_basis === "string" && { basis: exception.retention_basis }),
                ...(typeof exception.retention_scope === "string" && { scope: exception.retention_scope }),
              },
            ];
      });
      return {
        acceptedAt,
        exceptions,
        ...(firstReturnedAt !== undefined && { firstReturnedAt }),
        ...(receiptAt !== undefined && { receiptAt }),
        ...(completedAt !== undefined && { completedAt }),
      };
    },
  };
}
