import { Hono } from "hono";
import { describe, expect, it } from "vitest";
import type { AccountStorageModeValue } from "@opendatalabs/personal-server-ts-core/api";
import { ProtocolError } from "@opendatalabs/personal-server-ts-core/errors";
import { hostedReads, type HostedReadsDeps } from "./hosted-reads.js";

/** A server whose route learns of the switch right before it answers. */
function setup({
  switchAt = "answer" as "answer" | "log",
  onReport = () => {},
  ...deps
}: Partial<HostedReadsDeps> & {
  switchAt?: "answer" | "log";
  onReport?: () => void;
} = {}) {
  let mode: AccountStorageModeValue = "unswitched";
  const reach = (point: typeof switchAt) => {
    if (point === switchAt) mode = "switched";
  };
  const answer = () => {
    reach("answer");
    return new Response("old-secret", { headers: { "x-old": "old-secret" } });
  };
  const app = new Hono();
  app.use(
    "*",
    hostedReads({
      auth: {
        authorizeOwner: async () => undefined,
        authorizeBuilderRead: async () => undefined,
        authorizeBuilderList: async () => ({ grantedScopes: ["a.b"] }),
      } as unknown as HostedReadsDeps["auth"],
      accountStorageMode: { owner: "owner", read: () => mode },
      refreshAccountMode: async () => {},
      loadScopes: async (scopes) =>
        scopes.map((scope) => ({ scope, state: "absent" })),
      serveData: async () => ({
        response: answer(),
        isNewest: () => mode === "unswitched",
        takeRecords: () => ({
          write: async () => reach("log"),
          report: () => onReport(),
        }),
      }),
      ...deps,
    }),
  );
  app.all("*", answer);
  app.onError((err, c) =>
    err instanceof ProtocolError
      ? c.json(err.toJSON(), err.code as 503)
      : c.text("unexpected", 500),
  );
  return app;
}

describe("hosted reads", () => {
  it.each([
    "/v1/data",
    "/v1/data/a.b",
    "/v1/data/additions",
    "/v1/access-logs",
  ])(
    "throws away the answer of %s when the account switched meanwhile",
    async (path) => {
      const response = await setup().request(path);
      expect(response.status).toBe(503);
      expect(response.headers.get("x-old")).toBeNull();
      expect(await response.text()).toContain("STREAM_READ_UNAVAILABLE");
    },
  );

  it("throws away the answer when the account switched while it was logged", async () => {
    let reported = false;
    const onReport = () => void (reported = true);
    const response = await setup({ switchAt: "log", onReport }).request(
      "/v1/data/a.b",
    );
    expect(response.status).toBe(503);
    expect(response.headers.get("x-old")).toBeNull();
    expect(reported).toBe(false);
    expect(await response.text()).not.toContain("old-secret");
  });

  it.each(["/v1/data", "/v1/data/not-a-scope"])(
    "waits for the check of the account mode no longer than a read may: %s",
    async (path) => {
      const startedAt = Date.now();
      const response = await setup({
        deadlineOf: (from) => from + 300,
        auth: {
          authorizeOwner: async () => undefined,
          authorizeBuilderRead: async () => undefined,
          authorizeBuilderList: async () => null,
        } as unknown as HostedReadsDeps["auth"],
        refreshAccountMode: () => new Promise(() => {}),
      }).request(path);
      expect(Date.now() - startedAt).toBeLessThan(1_500);
      expect(response.status).toBe(503);
    },
  );

  it("refuses a write to any route, also one it does not know", async () => {
    for (const path of ["/v1/data/additions", "/v1/added-later", "/mcp"])
      expect((await setup().request(path, { method: "POST" })).status).toBe(
        409,
      );
  });
});
