/**
 * DRK stanza delivery (DRK Minimum spec 4.9).
 *
 *   PUT /v1/owner/drk-stanza
 *     body { owner, drkId, streamRoot, wrap?, active, capsule? }
 *     -> 200 { ok: true, drkId, active, streamRoot, restartRequired }
 *            (restartRequired: the server booted with no owner key, so its
 *            key-dependent services start only after a restart)
 *     Refusals, in check order (nothing is stored or swapped on any):
 *     -> 400 INVALID_BODY | OWNER_MISMATCH
 *            | DRK_ID_MISMATCH (another drkId than the one held)
 *            | STREAM_ROOT_CHANGED | WRAP_REQUIRED | CAPSULE_REQUIRED
 *            | ACTIVE_REQUIRED (inactive with no legacy key)
 *            | WRAP_INVALID | DRK_ID_MISMATCH (wrap or capsule opens wrong)
 *            | CAPSULE_INVALID (not the owner's signature, or not the held one)
 *     then, for a first stanza or one with a wrap or capsule the server does
 *     not hold, `GET {gateway}/v1/key-state/{owner}` verified for the owner:
 *     -> 503 KEY_STATE_UNAVAILABLE (retryable; with the gateway's Retry-After
 *            when the gateway rate limited the read)
 *        | 409 KEY_STATE_NOT_FOUND
 *        | 400 KEY_STATE_MISMATCH
 *
 * Owner only (Web3Signed, owner session, dev token or PS_ACCESS_TOKEN), a body
 * of at most 64 KiB (413 above it), 405 for any other method.
 */

import { Hono } from "hono";
import { ProtocolError } from "@opendatalabs/personal-server-ts-core/errors";
import type { GatewayClient } from "@opendatalabs/vana-sdk/node";
import type { TokenStore } from "../token-store.js";
import { createServerApiAuth } from "../api-auth.js";
import { createBodyLimit } from "../middleware/body-limit.js";
import {
  KeyStateUnavailableError,
  type DrkStanzaService,
} from "../drk/stanza.js";

const MAX_BODY_BYTES = 64 * 1024;

export interface DrkStanzaRouteDeps {
  serverOrigin: string | (() => string);
  serverOwner?: `0x${string}`;
  gateway: GatewayClient;
  devToken?: string;
  accessToken?: string;
  tokenStore?: TokenStore;
  drkStanza: DrkStanzaService;
}

export function drkStanzaRoutes(deps: DrkStanzaRouteDeps): Hono {
  const app = new Hono();
  const auth = createServerApiAuth({
    serverOrigin: deps.serverOrigin,
    serverOwner: deps.serverOwner,
    gateway: deps.gateway,
    devToken: deps.devToken,
    accessToken: deps.accessToken,
    tokenStore: deps.tokenStore,
  });

  app.use("/", createBodyLimit(MAX_BODY_BYTES));

  app.put("/", async (c) => {
    await auth.authorizeOwner(c.req.raw);
    const body: unknown = await c.req.json().catch(() => {
      throw new ProtocolError(400, "INVALID_BODY", "Body must be JSON");
    });
    let status: Awaited<ReturnType<DrkStanzaService["deliver"]>>;
    try {
      status = await deps.drkStanza.deliver(body);
    } catch (error) {
      if (error instanceof KeyStateUnavailableError) {
        if (error.retryAfter !== undefined) {
          c.header("Retry-After", error.retryAfter);
        }
        return c.json(error.toJSON(), 503);
      }
      throw error;
    }
    return c.json({ ok: true, ...status }, 200);
  });

  app.all("/", (c) => {
    c.header("Allow", "PUT");
    return c.json(
      new ProtocolError(
        405,
        "METHOD_NOT_ALLOWED",
        "Method not allowed",
      ).toJSON(),
      405,
    );
  });

  return app;
}
