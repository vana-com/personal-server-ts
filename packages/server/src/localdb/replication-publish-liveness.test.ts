import { afterEach, expect, it, vi } from "vitest";
import { zeroHash } from "viem";
import { createGatewayStreamLogWriter } from "../../../core/src/localdb/log-gateway-writer.js";
import { phoneKeyPieceBudget } from "../../../core/src/localdb/log-key-pieces.js";
import type { StreamLogAttempt } from "../../../core/src/localdb/log-replication-evidence.js";
import {
  closeWorldDrivers,
  CONNECTION_ID,
  fixtureEvidence,
  LOG,
  replicaLogFixture,
  world,
} from "./log-world.test-utils.js";

afterEach(closeWorldDrivers);

function fakeWriter(replies: Response[]) {
  const owner = `0x${"10".repeat(20)}` as const;
  const attempt: StreamLogAttempt = {
    owner,
    scope: LOG,
    position: 1,
    generation: 1,
    suppressionCount: 0,
    attemptId: zeroHash,
    control: {
      scope: "fixture",
      position: 0,
      dataHash: zeroHash,
      metadataHash: zeroHash,
    },
    predecessor: null,
    request: { ownerAddress: owner, rows: [], requires: [] },
    wireBody: '{"fixture":"original retained request"}',
  };
  const fetch = vi.fn<typeof globalThis.fetch>(async () => {
    const reply = replies.shift();
    if (!reply) throw new Error("Unexpected fixture request");
    return reply;
  });
  const writer = createGatewayStreamLogWriter({
    origin: "https://gateway.test",
    signer: { signAddData: async () => zeroHash },
    protocolProof: async () => zeroHash,
    canSubmit: async () => true,
    requestSigner: { signRequest: async () => "fixture" },
    fetch,
  });
  return { writer, attempt, fetch };
}

it("keeps an untyped rollout refusal retryable and can send the same bytes after recovery", async () => {
  const { writer, attempt, fetch } = fakeWriter([
    new Response("Upgrade temporarily required", { status: 426 }),
    new Response(null, { status: 200 }),
  ]);
  await expect(writer.submit(attempt)).rejects.toMatchObject({
    name: "AmbiguousRegistryReplyError",
    message: expect.stringContaining("HTTP 426"),
  });
  await expect(writer.submit(attempt)).resolves.toBeUndefined();
  expect(fetch.mock.calls.map(([, init]) => init?.body)).toEqual([
    attempt.wireBody,
    attempt.wireBody,
  ]);
});

it("still recognizes a typed scope retirement as terminal", async () => {
  const { writer, attempt } = fakeWriter([
    Response.json({ code: "scope-retired" }, { status: 410 }),
  ]);
  await expect(writer.submit(attempt)).rejects.toMatchObject({
    name: "GatewayPublicationRefusedError",
    status: 410,
    code: "scope-retired",
  });
});

it("drops a superseded preview even when the competing blob cannot load", async () => {
  const w = await world({ streams: 1 });
  const sender = await w.device("sender");
  const competitor = await w.device("competitor");
  let failGet = false;
  const reader = await w.device("reader", {
    replication: fixtureEvidence(w, { finalizedThrough: 1 }),
    async beforeGet() {
      if (failGet) throw new Error("competing blob unavailable");
    },
  });
  const row = {
    connectionId: CONNECTION_ID,
    stream: "s0",
    recordKey: "preview-only",
  };
  await sender.run("seed", [{ stream: "s0", id: "base" }]);
  await sender.cycle();
  await reader.sync.apply();
  await competitor.cycle();
  await sender.run("preview", [{ stream: "s0", id: row.recordKey }], {
    full: false,
  });
  await sender.cycle();
  await reader.sync.apply();
  expect(await reader.position()).toBe(1);
  expect(await reader.sync.ownerRecords.getRecord(row)).toMatchObject({
    confirmation: "provisional",
  });

  w.gateway.versions.get(LOG)!.splice(1);
  await competitor.run("competing", [{ stream: "s0", id: "competing" }], {
    full: false,
  });
  await competitor.cycle();
  failGet = true;
  await expect(reader.sync.apply()).rejects.toThrow(
    "competing blob unavailable",
  );
  expect(await reader.position()).toBe(1);
  expect(await reader.sync.ownerRecords.getRecord(row)).toBeNull();
  expect(
    await reader.db.query("SELECT 1 FROM log_preview_segments"),
  ).toHaveLength(0);
});

it("releases a staged large record when final apply cannot commit", async () => {
  const w = await world({ streams: 1 });
  const { replication, evidence } = replicaLogFixture(w);
  const keyPieceBudget = phoneKeyPieceBudget(32 * 1024 * 1024);
  const writer = await w.device("writer", { replication, keyPieceBudget });
  let attemptedFinalCommit = false;
  const reader = await w.device("reader", {
    replication: evidence,
    keyPieceBudget,
    async batch(statements, commit) {
      if (
        statements.some(({ sql }) =>
          sql.startsWith("INSERT OR REPLACE INTO log_final_slots"),
        )
      ) {
        attemptedFinalCommit = true;
        throw new Error("fixture final commit rejected");
      }
      return commit(statements);
    },
  });
  await writer.run(
    "large",
    [{ stream: "s0", id: "k".repeat(17 * 1024 * 1024) }],
    {
      full: false,
    },
  );
  await writer.cycle();
  await expect(reader.sync.apply()).rejects.toThrow(
    "fixture final commit rejected",
  );
  expect(attemptedFinalCommit).toBe(true);
  expect(await reader.position()).toBe(0);
  expect(
    await reader.db.query("SELECT 1 FROM log_apply_payloads"),
  ).toHaveLength(0);
}, 60_000);
