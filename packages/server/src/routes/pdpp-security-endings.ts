/**
 * Security endings (PDPP Core §7, AS item 46, case P7).
 *
 * `POST /pdpp/security-endings` — the operator ends an app's access on this
 * server for a security reason (a compromised or delisted app), without each
 * owner having to end it by hand.
 *
 * Operator-authenticated exactly like `POST /pdpp/declarations`: the
 * credential is the operator's, never an owner token or an app token, and the
 * route is not mounted when no operator credential is configured. The grant
 * ending, token and refresh-family revocation, and durable history entry are
 * the ones an owner's revocation uses (`GrantLifecycleService.securityEnd`).
 * No erasure instruction is created: the owner later sees the ending and its
 * reason and still chooses whether the app deletes what it holds.
 */

import { Hono } from "hono";
import { timingSafeEqual } from "node:crypto";
import type { Logger } from "pino";
import { z } from "zod";
import type { GrantLifecycleService } from "@opendatalabs/personal-server-ts-core/pdpp";

export interface PdppSecurityEndingRouteDeps {
  logger: Logger;
  lifecycle: Pick<GrantLifecycleService, "securityEnd">;
  /** The operator credential; the route is not mounted without one. */
  operatorToken?: string;
}

/**
 * Plain text shown to owners: 1 to 300 characters, no control, format or
 * line-separator characters. Markup is never interpreted, only stored.
 */
const Reason = z
  .string()
  .min(1)
  .max(300)
  .regex(/^[^\p{Cc}\p{Cf}\u2028\u2029]*$/u)
  .refine((s) => s.trim().length > 0);

const Id = z.string().min(1).max(2048);

const Body = z.union([
  z.strictObject({ client_id: Id, reason: Reason }),
  z.strictObject({
    grant_ids: z.array(Id).min(1).max(1000),
    reason: Reason,
  }),
]);

export function pdppSecurityEndingRoutes(
  deps: PdppSecurityEndingRouteDeps,
): Hono {
  const app = new Hono();
  const headers = { "Cache-Control": "no-store" };

  app.post("/security-endings", async (c) => {
    if (!authorized(c.req.header("authorization"), deps.operatorToken)) {
      return c.json(
        {
          error: "unauthorized",
          error_description: "Security endings require the operator credential",
        },
        401,
        headers,
      );
    }

    let raw: unknown;
    try {
      raw = await c.req.json();
    } catch {
      raw = undefined;
    }
    const parsed = Body.safeParse(raw);
    if (!parsed.success) {
      return c.json(
        {
          error: "invalid_request",
          error_description:
            "Body must be JSON with exactly one of client_id (string) or grant_ids (non-empty string array), and reason (plain text, 1-300 characters, no control characters)",
        },
        400,
        headers,
      );
    }

    const body = parsed.data;
    const result = deps.lifecycle.securityEnd({
      reason: body.reason,
      ...("client_id" in body
        ? { clientId: body.client_id }
        : { grantIds: body.grant_ids }),
    });
    deps.logger.info(
      {
        ended: result.ended.length,
        alreadyEnded: result.already_ended.length,
        notFound: result.not_found.length,
      },
      "PDPP security ending applied",
    );
    return c.json(result, 200, headers);
  });

  return app;
}

/** Constant-time bearer comparison, as the declarations route. */
function authorized(header: string | undefined, expected?: string): boolean {
  if (!expected) return false;
  if (!header?.toLowerCase().startsWith("bearer ")) return false;
  const presented = Buffer.from(header.slice(7).trim());
  const secret = Buffer.from(expected);
  if (presented.length !== secret.length) return false;
  return timingSafeEqual(presented, secret);
}
