import { Hono } from "hono";
import Database from "better-sqlite3";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createMemoryRecordStore,
  createStreamDeclarationRegistry,
  type PdppRecordStore,
} from "@opendatalabs/personal-server-ts-core/storage/pdpp-records";
import { createFixtureAuthorizationService } from "@opendatalabs/personal-server-ts-core/ports/pdpp-auth.test-utils";
import type {
  Grant,
  PdppTokenContext,
} from "@opendatalabs/personal-server-ts-core/ports/pdpp-auth";
import { createTestBoundRecordStore } from "../__fixtures__/bound-record-store.js";
import { pdppBlobsRoutes } from "../routes/pdpp-blobs.js";
import { pdppRecordsRoutes } from "../routes/pdpp-records.js";
import {
  recordReadGrantLimiter,
  type RecordReadRatePolicy,
} from "@opendatalabs/personal-server-ts-core/pdpp-http";

const declarations = createStreamDeclarationRegistry([
  {
    name: "media",
    semantics: "append_only",
    primaryKey: ["id"],
    cursorField: "emitted_at",
    requiredFields: ["id"],
  },
]);

function grantFor(grantId: string): Grant {
  return {
    version: "0.1.0",
    grant_id: grantId,
    issued_at: "2026-01-01T00:00:00Z",
    subject: { id: "sub_1" },
    client: { client_id: grantId },
    source: { kind: "provider_native", id: "src_1" },
    source_declaration: { version: "1" },
    purpose_code: "test",
    access_mode: "continuous",
    streams: [
      {
        name: "media",
        instance_ids: ["inst_1"],
        fields: ["id", "blob_ref"],
      },
    ],
  };
}

const backends: Array<{ name: string; createStore: () => PdppRecordStore }> = [
  { name: "memory", createStore: () => createMemoryRecordStore() },
  {
    name: "sqlite",
    createStore: () => createTestBoundRecordStore(new Database(":memory:")),
  },
];

describe.each(backends)(
  "PDPP record read rate admission ($name store)",
  ({ createStore }) => {
    const stores: PdppRecordStore[] = [];
    afterEach(() => {
      for (const store of stores.splice(0)) store.close();
    });

    /** Records and blobs mounted as the product mounts them: one limiter. */
    function setup(
      policy: RecordReadRatePolicy | null = {
        burstRequests: 1,
        requestsPerSecond: 1,
      },
    ) {
      let now = 0;
      const readRateLimit = policy
        ? recordReadGrantLimiter(policy, () => now)
        : undefined;
      const store = createStore();
      stores.push(store);
      const meta = store.storeBlobBytes(
        new Uint8Array([1, 2, 3]),
        "application/octet-stream",
      );
      store.ingestBatch(
        [
          {
            instance: "inst_1",
            stream: "media",
            key: "media_1",
            data: { id: "media_1", blob_ref: { blob_id: meta.blobId } },
            emitted_at: "2026-04-01T00:00:00.000Z",
          },
        ],
        () => "append_only",
        () => ["id"],
      );
      const tokens: Record<string, PdppTokenContext> = {
        "owner-tok": {
          active: true,
          tokenKind: "owner",
          subjectId: "sub_1",
          instanceIds: ["inst_1"],
        },
        "client-a": {
          active: true,
          tokenKind: "client",
          subjectId: "sub_1",
          grant: grantFor("grant_a"),
        },
        "client-b": {
          active: true,
          tokenKind: "client",
          subjectId: "sub_1",
          grant: grantFor("grant_b"),
        },
        // Streams the grant never named: a real refusal, not a budget one.
        "client-nostream": {
          active: true,
          tokenKind: "client",
          subjectId: "sub_1",
          grant: { ...grantFor("grant_c"), streams: [] },
        },
        // An active client token that carries no grant at all.
        "client-nogrant": {
          active: true,
          tokenKind: "client",
          subjectId: "sub_1",
        },
        "dead-tok": { active: false },
      };
      const auth = createFixtureAuthorizationService(tokens);
      const readBlobBytes = vi.fn(async (id: string) => store.getBlobBytes(id));
      const app = new Hono();
      app.route(
        "/v1",
        pdppRecordsRoutes({
          readRateLimit,
          store,
          auth,
          declarations,
          ownerSubjectId: "sub_1",
          accountStorageMode: { owner: "sub_1", read: () => "unswitched" },
          instancesForSubject: () => ["inst_1"],
        }),
      );
      app.route(
        "/v1/blobs",
        pdppBlobsRoutes({
          readRateLimit,
          store,
          auth,
          declarations,
          instancesForSubject: () => ["inst_1"],
          readBlobBytes,
        }),
      );
      const request = (
        token: string,
        path: string,
        init: { method?: string; headers?: Record<string, string> } = {},
      ) =>
        app.request(path, {
          method: init.method ?? "GET",
          headers: { Authorization: `Bearer ${token}`, ...init.headers },
        });
      return {
        request,
        readBlobBytes,
        blobPath: `/v1/blobs/${meta.blobId}?instance_id=inst_1`,
        setNow: (ms: number) => {
          now = ms;
        },
      };
    }

    const LIST = "/v1/streams/media/records";

    it("shares one grant budget across records and blobs, and answers 429 before any bytes", async () => {
      const { request, readBlobBytes, blobPath, setNow } = setup();
      expect((await request("client-a", "/v1/streams")).status).toBe(200);
      const refusedRecord = await request("client-a", LIST);
      expect(refusedRecord.status).toBe(429);
      expect(refusedRecord.headers.get("Retry-After")).toBe("1");
      expect(await refusedRecord.json()).toMatchObject({
        error: { code: "rate_limit_exceeded", type: "rate_limit_error" },
      });
      const refusedBlob = await request("client-a", blobPath);
      expect(refusedBlob.status).toBe(429);
      expect(refusedBlob.headers.get("Retry-After")).toBe("1");
      expect(readBlobBytes).not.toHaveBeenCalled();

      expect((await request("dead-tok", LIST)).status).toBe(401);
      expect((await request("client-b", LIST)).status).toBe(200);
      expect((await request("owner-tok", LIST)).status).toBe(200);
      expect((await request("owner-tok", LIST)).status).toBe(200);
      setNow(1_000);
      expect((await request("client-a", LIST)).status).toBe(200);
    });

    it("charges single-record and stream-metadata reads to the same budget", async () => {
      const { request, setNow } = setup({
        burstRequests: 3,
        requestsPerSecond: 1,
      });
      expect((await request("client-a", `${LIST}/media_1`)).status).toBe(200);
      expect((await request("client-a", "/v1/streams/media")).status).toBe(200);
      expect((await request("client-a", LIST)).status).toBe(200);
      expect((await request("client-a", LIST)).status).toBe(429);
      expect((await request("client-a", `${LIST}/media_1`)).status).toBe(429);
      expect((await request("client-a", "/v1/streams/media")).status).toBe(429);
      setNow(1_000);
      expect((await request("client-a", LIST)).status).toBe(200);
    });

    it("answers a HEAD blob request from metadata, spending nothing even over budget", async () => {
      const { request, readBlobBytes, blobPath } = setup();
      expect((await request("client-a", blobPath)).status).toBe(200);
      // The one read of the budget is spent; HEAD sends no bytes.
      for (let i = 0; i < 3; i++) {
        const head = await request("client-a", blobPath, { method: "HEAD" });
        expect(head.status).toBe(200);
        expect(await head.text()).toBe("");
      }
      expect(readBlobBytes).toHaveBeenCalledTimes(1);
      expect((await request("client-a", blobPath)).status).toBe(429);
    });

    it("does not spend a read on a range that cannot be satisfied", async () => {
      const { request, blobPath } = setup();
      // The blob is 3 bytes; the one read of the budget must survive 416s.
      for (let i = 0; i < 3; i++) {
        const refused = await request("client-a", blobPath, {
          headers: { Range: "bytes=10-20" },
        });
        expect(refused.status).toBe(416);
      }
      expect((await request("client-a", blobPath)).status).toBe(200);
      expect((await request("client-a", blobPath)).status).toBe(429);
    });

    describe("a read refused for another reason spends no budget", () => {
      it("an ungranted stream answers its own refusal, never 429, however often it is asked", async () => {
        const { request } = setup();
        for (let attempt = 0; attempt < 3; attempt++) {
          const res = await request("client-nostream", LIST);
          expect(res.status).toBe(403);
          expect((await res.json()).error.code).toBe(
            "grant_stream_not_allowed",
          );
        }
        // The same grant's budget is still whole afterwards.
        const ok = await request("client-nostream", "/v1/streams");
        expect(ok.status).toBe(200);
      });

      it("a malformed query answers 400, never 429, and the budget is kept", async () => {
        const { request } = setup();
        for (let attempt = 0; attempt < 3; attempt++) {
          const res = await request("client-a", `${LIST}?limit=abc`);
          expect(res.status).toBe(400);
        }
        expect((await request("client-a", LIST)).status).toBe(200);
        expect((await request("client-a", LIST)).status).toBe(429);
      });

      it("an unsupported PDPP-Version answers its own refusal and the budget is kept", async () => {
        const { request } = setup();
        for (let attempt = 0; attempt < 3; attempt++) {
          const res = await request("client-a", LIST, {
            headers: { "PDPP-Version": "1999-01-01" },
          });
          expect(res.status).toBe(400);
          expect((await res.json()).error.code).toBe("unsupported_version");
        }
        expect((await request("client-a", LIST)).status).toBe(200);
      });

      it("a blob the grant cannot read answers 404 even with the budget spent, and spends none", async () => {
        const { request, blobPath } = setup();
        const unknown = "/v1/blobs/blob_unknown?instance_id=inst_1";
        // Spend the whole budget on a real read first.
        expect((await request("client-a", blobPath)).status).toBe(200);
        expect((await request("client-a", blobPath)).status).toBe(429);
        const res = await request("client-a", unknown);
        expect(res.status).toBe(404);
        // A grant naming no stream never spends: its blob read stays 404.
        for (let attempt = 0; attempt < 3; attempt++) {
          expect((await request("client-nostream", blobPath)).status).toBe(404);
        }
        expect((await request("client-nostream", "/v1/streams")).status).toBe(
          200,
        );
      });

      it("a record that does not exist answers 404 even with the budget spent, and spends none", async () => {
        const { request } = setup();
        expect((await request("client-a", `${LIST}/missing`)).status).toBe(404);
        // The 404 spent nothing, so the one read of the budget is still there.
        expect((await request("client-a", `${LIST}/media_1`)).status).toBe(200);
        expect((await request("client-a", `${LIST}/media_1`)).status).toBe(429);
        expect((await request("client-a", `${LIST}/missing`)).status).toBe(404);
      });

      it("a blob request without instance_id answers 400 and spends none", async () => {
        const { request, blobPath } = setup();
        const noInstance = blobPath.split("?")[0]!;
        expect((await request("client-a", noInstance)).status).toBe(400);
        expect((await request("client-a", blobPath)).status).toBe(200);
      });
    });

    it("refuses an active client token with no grant instead of reading it unmetered", async () => {
      const { request, blobPath } = setup();
      const list = await request("client-nogrant", "/v1/streams");
      expect(list.status).toBe(401);
      expect((await list.json()).error.code).toBe("grant_revoked");
      const blob = await request("client-nogrant", blobPath);
      expect(blob.status).toBeGreaterThanOrEqual(400);
      expect(blob.status).not.toBe(200);
    });

    it("admits a new grant when the table is full, never refusing it for that", async () => {
      const { request } = setup({
        burstRequests: 2,
        requestsPerSecond: 1,
        maxGrants: 1,
      });
      expect((await request("client-a", LIST)).status).toBe(200);
      expect((await request("client-b", LIST)).status).toBe(200);
      expect((await request("client-b", LIST)).status).toBe(200);
      expect((await request("client-b", LIST)).status).toBe(429);
    });

    it("does not limit anything when the limit is off", async () => {
      const { request, blobPath } = setup(null);
      for (let attempt = 0; attempt < 5; attempt++) {
        expect((await request("client-a", LIST)).status).toBe(200);
        expect((await request("client-a", blobPath)).status).toBe(200);
      }
    });
  },
);
