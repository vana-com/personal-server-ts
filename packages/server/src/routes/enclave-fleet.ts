import { timingSafeEqual } from "node:crypto";
import { Hono } from "hono";
import { ScopeSchema } from "@opendatalabs/vana-sdk/protocol/scopes";
import { isPhysicalScope } from "@opendatalabs/personal-server-ts-core/stream-sync";
import {
  isScopePattern,
  scopePatternCovers,
  type ScopeLoad,
} from "@opendatalabs/personal-server-ts-core/sync";
import { createBodyLimit } from "../middleware/body-limit.js";

interface Observed {
  dataVersion: number | null;
  ready: boolean;
  /** Each read gets the newest version itself: any asked-for version is met. */
  current?: true;
}

/** As many as the fleet controller passes on. */
const MAX_SCOPES = 64;

/** A scope, or the pattern of a grant (`chatgpt.*`, `*`). */
function isReadable(scope: string): boolean {
  if (scope === "*") return true;
  // Ruling Q7: stream-sync names never reach the SDK ScopeSchema.
  if (isPhysicalScope(scope)) return false;
  return ScopeSchema.safeParse(
    isScopePattern(scope) ? scope.replace(/\*$/, "any") : scope,
  ).success;
}

/** Sandbox-local endpoint. Never mounted on a full PS or a public router. */
export function enclaveFleetRoutes(deps: {
  accessToken: string;
  hydrate(scopes: string[], signal: AbortSignal): Promise<readonly ScopeLoad[]>;
  /** What `loads` found under `scope`. */
  observe(
    scope: string,
    loads: readonly ScopeLoad[],
  ): Observed | Promise<Observed>;
}): Hono {
  const app = new Hono();
  app.use("*", createBodyLimit(32 * 1024));
  app.post("/readiness", async (c) => {
    const received = Buffer.from(c.req.header("authorization") ?? "");
    const expected = Buffer.from(`Bearer ${deps.accessToken}`);
    if (
      received.length !== expected.length ||
      !timingSafeEqual(received, expected)
    )
      return c.json({ error: "authorization required" }, 401);
    const body = (await c.req.json().catch(() => null)) as {
      scopes?: Array<{ scope: string; minimumVersion?: number }>;
      hydrate?: boolean;
    } | null;
    if (
      !body ||
      !Array.isArray(body.scopes) ||
      body.scopes.length > MAX_SCOPES ||
      body.scopes.some(
        (s) =>
          !s ||
          typeof s.scope !== "string" ||
          !isReadable(s.scope) ||
          (s.minimumVersion !== undefined &&
            (!Number.isSafeInteger(s.minimumVersion) || s.minimumVersion < 1)),
      )
    ) {
      return c.json({ error: "invalid scopes" }, 400);
    }
    const loads = body.hydrate
      ? await deps.hydrate(
          body.scopes.map((s) => s.scope),
          c.req.raw.signal,
        )
      : [];
    // Told apart from "pending": waiting does not help, and the read itself
    // says what is wrong.
    const isUnavailable = (scope: string) =>
      loads.some(
        (load) =>
          (load.state === "failed" && scopePatternCovers(scope, load.scope)) ||
          (load.state === "deleted" && load.scope === scope),
      );
    return c.json(
      await Promise.all(
        body.scopes.map(async (s) => {
          const observed = await deps.observe(s.scope, loads);
          const dataVersion = observed.current
            ? (s.minimumVersion ?? 1)
            : observed.dataVersion;
          return {
            scope: s.scope,
            dataVersion,
            state: isUnavailable(s.scope)
              ? "error"
              : observed.ready &&
                  dataVersion !== null &&
                  dataVersion >= (s.minimumVersion ?? 1)
                ? "ready"
                : "pending",
            observedAt: new Date().toISOString(),
          };
        }),
      ),
    );
  });
  return app;
}
