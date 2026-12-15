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
import { createHash, timingSafeEqual } from "node:crypto";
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

/** Ids listed in one audit line; the line also carries the full count. */
const AUDIT_ID_CAP = 100;

export function pdppSecurityEndingRoutes(
  deps: PdppSecurityEndingRouteDeps,
): Hono {
  const app = new Hono();
  const headers = { "Cache-Control": "no-store" };
  // A short fingerprint of the configured operator credential, so a log
  // reader can tell which credential acted (and see it change on rotation)
  // without the secret. Only the configured token is fingerprinted, never a
  // value a caller presented.
  const credentialId = deps.operatorToken
    ? createHash("sha256").update(deps.operatorToken).digest("hex").slice(0, 8)
    : undefined;

  app.post("/security-endings", async (c) => {
    /**
     * One structured line for every call, whatever its outcome. The route is
     * an emergency action behind one shared credential, so a dispute or a
     * probing attempt must be reconstructable from these lines alone. Never
     * carries the credential or the presented header.
     */
    const audit = (
      level: "info" | "warn",
      fields: Record<string, unknown>,
    ) =>
      deps.logger[level](
        {
          audit: "pdpp.security_ending",
          actor: "operator",
          credential_id: credentialId,
          source_ip: c.req.header("x-forwarded-for")?.split(",")[0]?.trim(),
          user_agent: c.req.header("user-agent"),
          ...fields,
        },
        fields.outcome === "applied"
          ? "PDPP security ending applied"
          : "PDPP security ending refused",
      );
    const presented = c.req.header("authorization");
    if (!authorized(presented, deps.operatorToken)) {
      audit("warn", {
        outcome: "unauthorized",
        failure: !deps.operatorToken
          ? "no_operator_credential"
          : !presented
            ? "missing_credential"
            : "invalid_credential",
      });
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
      audit("warn", { outcome: "invalid_request" });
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
    const ids = (list: readonly string[]) => ({
      count: list.length,
      ids: list.slice(0, AUDIT_ID_CAP),
    });
    audit("info", {
      outcome: "applied",
      reason: body.reason,
      target:
        "client_id" in body
          ? { client_id: body.client_id }
          : { grant_ids: ids(body.grant_ids) },
      ended: ids(result.ended),
      already_ended: ids(result.already_ended),
      not_found: ids(result.not_found),
    });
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
