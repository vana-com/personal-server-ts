import { Hono } from "hono";
import { describe, expect, it, vi } from "vitest";
import type { PdppTokenContext } from "@opendatalabs/personal-server-ts-core/ports";
import { pdppBlobsRoutes, type PdppBlobsRouteDeps } from "../routes/pdpp-blobs.js";
import {
  pdppRecordsRoutes,
  type PdppRecordsRouteDeps,
} from "../routes/pdpp-records.js";
import { recordReadGrantLimiter } from "./record-read-rate.js";

describe("PDPP record read rate admission", () => {
  it("shares grant limits across records and blobs before record lookup", async () => {
    let now = 0;
    const readRateLimit = recordReadGrantLimiter(
      { burstRequests: 1, requestsPerSecond: 1 },
      () => now,
    );
    const resolveToken = (token: string): PdppTokenContext => {
      if (token === "owner") {
        return {
          active: true,
          tokenKind: "owner",
          subjectId: "owner-subject",
          instanceIds: ["instance"],
        };
      }
      if (token !== "client-a" && token !== "client-b") {
        return { active: false };
      }
      return {
        active: true,
        tokenKind: "client",
        clientId: token,
        grant: { grant_id: token, streams: [] } as NonNullable<PdppTokenContext["grant"]>,
      };
    };
    const listStreams = vi.fn(() => []);
    const prepareReads = vi.fn(async () => {
      throw new Error("a refused blob read must not start lookup");
    });
    const store = { listStreams } as unknown as PdppRecordsRouteDeps["store"];
    const auth = { resolveToken } as PdppRecordsRouteDeps["auth"];
    const declarations = {
      list: () => [],
    } as unknown as PdppRecordsRouteDeps["declarations"];
    const app = new Hono();
    app.route(
      "/v1",
      pdppRecordsRoutes({
        readRateLimit,
        store,
        auth,
        declarations,
        ownerSubjectId: "owner-subject",
        instancesForSubject: () => ["instance"],
        accountStorageMode: {
          read: () => "unswitched",
        } as NonNullable<PdppRecordsRouteDeps["accountStorageMode"]>,
      }),
    );
    app.route(
      "/v1/blobs",
      pdppBlobsRoutes({
        readRateLimit,
        store,
        auth: auth as PdppBlobsRouteDeps["auth"],
        declarations,
        prepareReads,
      }),
    );
    const read = (token: string, path = "/v1/streams") =>
      app.request(path, { headers: { Authorization: "Bearer " + token } });
    expect((await read("client-a")).status).toBe(200);
    const refusedRecord = await read("client-a");
    expect(refusedRecord.status).toBe(429);
    expect(refusedRecord.headers.get("Retry-After")).toBe("1");
    expect(await refusedRecord.json()).toMatchObject({
      error: { code: "rate_limit_exceeded", type: "rate_limit_error" },
    });
    expect(listStreams).toHaveBeenCalledTimes(1);
    const refusedBlob = await read("client-a", "/v1/blobs/blob?instance_id=instance");
    expect(refusedBlob.status).toBe(429);
    expect(refusedBlob.headers.get("Retry-After")).toBe("1");
    expect(prepareReads).not.toHaveBeenCalled();

    expect((await read("invalid")).status).toBe(401);
    expect((await read("client-b")).status).toBe(200);
    expect((await read("owner")).status).toBe(200);
    expect((await read("owner")).status).toBe(200);
    now = 1_000;
    expect((await read("client-a")).status).toBe(200);
  });
});
