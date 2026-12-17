import { timingSafeEqual } from "node:crypto";
import { Hono, type MiddlewareHandler } from "hono";
import type { createPdppLookupRecorder } from "./pdpp-lookup-trace.js";
import { runWithLookupObservation } from "./pdpp-lookup-trace-context.js";

type Recorder = NonNullable<ReturnType<typeof createPdppLookupRecorder>>;

export const PDPP_REQUEST_ID_HEADER = "X-Pdpp-Request-Id";

/**
 * Observe every request, whatever its credentials: the caller is an ordinary
 * client or owner, not an operator. The request's decision is its response
 * status once the handler has answered: a 4xx or 5xx refused it, anything
 * else let it proceed. A refusal that happens before any lookup therefore has
 * no lookup event before its decision.
 */
export function pdppLookupTraceMiddleware(
  recorder: Recorder,
  contractDigestFor: (version: string) => string | undefined,
): MiddlewareHandler {
  return async (c, next) => {
    const observation = recorder.start();
    try {
      await runWithLookupObservation(
        { observation, contractDigestFor },
        async () => {
          await next();
        },
      );
    } finally {
      observation.decide(
        c.res.status >= 400 ? "refused" : "proceeded",
        c.res.status,
      );
      const answered = c.res.headers.get("Request-Id");
      if (answered) observation.recordResponseRequestId(answered);
      observation.complete();
      try {
        c.res.headers.set(PDPP_REQUEST_ID_HEADER, observation.requestId);
      } catch {
        c.res = new Response(c.res.body, c.res);
        c.res.headers.set(PDPP_REQUEST_ID_HEADER, observation.requestId);
      }
    }
  };
}

function operatorAuthorized(
  header: string | undefined,
  expected: string,
): boolean {
  if (!header?.toLowerCase().startsWith("bearer ")) return false;
  const presented = Buffer.from(header.slice(7).trim());
  const secret = Buffer.from(expected);
  return (
    presented.length === secret.length && timingSafeEqual(presented, secret)
  );
}

/**
 * GET /operator/lookup-trace/:requestId, operator credential only. An owner or
 * client credential is refused 403 and a request that carries none 401; a
 * request nobody recorded is 404, which is "no observation", never "no lookups".
 */
export function pdppLookupTraceRoutes(deps: {
  recorder: Recorder;
  operatorToken: string;
}): Hono {
  const app = new Hono();
  const operatorOnly = (header: string | undefined) =>
    operatorAuthorized(header, deps.operatorToken)
      ? undefined
      : {
          status: header ? (403 as const) : (401 as const),
          body: { error: header ? "forbidden" : "unauthorized" },
        };
  /** The requests that selected a contract, each with the Request-Id its own answer carried and the version token it sent. */
  app.get("/operator/lookup-trace", (c) => {
    const refused = operatorOnly(c.req.header("authorization"));
    if (refused) return c.json(refused.body, refused.status);
    return c.json({
      receipts: deps.recorder.contractReceipts().map((receipt) => ({
        requestId: receipt.requestId,
        responseRequestId: receipt.responseRequestId ?? null,
        requestedVersion: receipt.requestedVersion ?? null,
        contractAttempts: receipt.contractAttempts ?? null,
        complete:
          receipt.events.at(-1) !== undefined &&
          "complete" in receipt.events.at(-1)!,
      })),
    });
  });
  app.get("/operator/lookup-trace/:requestId", (c) => {
    const header = c.req.header("authorization");
    if (!operatorAuthorized(header, deps.operatorToken)) {
      return c.json(
        { error: header ? "forbidden" : "unauthorized" },
        header ? 403 : 401,
      );
    }
    const receipt = deps.recorder.completedReceipt(c.req.param("requestId"));
    if (!receipt) return c.json({ error: "no_observation" }, 404);
    return c.json({
      requestId: receipt.requestId,
      events: receipt.events,
      contractAttempts: receipt.contractAttempts ?? null,
    });
  });
  return app;
}
