import { timingSafeEqual } from "node:crypto";
import { Hono } from "hono";
import { ScopeSchema } from "@opendatalabs/vana-sdk/protocol/scopes";
import { isPhysicalScope } from "@opendatalabs/personal-server-ts-core/stream-sync";
import type { ScopeLoad } from "@opendatalabs/personal-server-ts-core/sync";
import { createBodyLimit } from "../middleware/body-limit.js";

interface Observed {
  dataVersion: number | null;
  ready: boolean;
  /** Each read gets the newest version itself: any asked-for version is met. */
  current?: true;
}

/** Sandbox-local endpoint. Never mounted on a full PS or a public router. */
export function enclaveFleetRoutes(deps: {
  accessToken: string;
  hydrate(scopes: string[]): Promise<readonly ScopeLoad[]>;
  observe(scope: string): Observed | Promise<Observed>;
}): Hono {
  const app = new Hono();
  app.use("*", createBodyLimit(16 * 1024));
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
      body.scopes.length > 32 ||
      body.scopes.some(
        (s) =>
          !s ||
          typeof s.scope !== "string" ||
          // Ruling Q7: stream-sync names never reach the SDK ScopeSchema.
          isPhysicalScope(s.scope) ||
          !ScopeSchema.safeParse(s.scope).success ||
          (s.minimumVersion !== undefined &&
            (!Number.isSafeInteger(s.minimumVersion) || s.minimumVersion < 1)),
      )
    ) {
      return c.json({ error: "invalid scopes" }, 400);
    }
    const loads = body.hydrate
      ? await deps.hydrate(body.scopes.map((s) => s.scope))
      : [];
    // Told apart from "pending": waiting does not help, and the read itself
    // says what is wrong.
    const unavailable = new Set(
      loads
        .filter((load) => load.state === "failed" || load.state === "deleted")
        .map((load) => load.scope),
    );
    return c.json(
      await Promise.all(
        body.scopes.map(async (s) => {
          const observed = await deps.observe(s.scope);
          const dataVersion = observed.current
            ? (s.minimumVersion ?? 1)
            : observed.dataVersion;
          return {
            scope: s.scope,
            dataVersion,
            state: unavailable.has(s.scope)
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
