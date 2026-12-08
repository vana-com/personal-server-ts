import { expect, it, vi } from "vitest";
import { zeroHash } from "viem";
import { createGatewayStreamLogWriter } from "./log-gateway-writer.js";
import type { StreamLogAttempt } from "./log-replication-evidence.js";

it("replays the exact prepared HTTP body while renewing request authorization", async () => {
  const owner = `0x${"10".repeat(20)}` as const;
  const control = {
    scope: "pdpp.fixture~",
    position: 0,
    dataHash: zeroHash,
    metadataHash: zeroHash,
  };
  const scope = control.scope + ".~log";
  const signature = `0x${"12".repeat(65)}` as const;
  const protocolProof = vi.fn(async () => signature);
  const signAddData = vi.fn(async () => `0x${"20".repeat(65)}` as const);
  const attempt: StreamLogAttempt = {
    owner,
    scope,
    control,
    position: 1,
    generation: 1,
    suppressionCount: 0,
    attemptId: `0x${"13".repeat(32)}`,
    predecessor: null,
    request: {
      ownerAddress: owner,
      requires: [],
      rows: [
        {
          scope,
          signature,
          dataHash: zeroHash,
          metadataHash: zeroHash,
          expectedVersion: "1",
          expectedHeadAbsent: true,
        },
      ],
    },
  };
  const sent: RequestInit[] = [];
  let authorization = 0;
  let reply = () => new Response(null, { status: 200 });
  const wire = () =>
    createGatewayStreamLogWriter({
      origin: "https://gateway.test",
      signer: { signAddData },
      protocolProof,
      canSubmit: async () => true,
      requestSigner: {
        signRequest: async () => `authorization-${++authorization}`,
      },
      fetch: (async (_input: unknown, init: RequestInit) => {
        sent.push(init);
        return reply();
      }) as typeof fetch,
    });
  const original = wire();
  const prepared = {
    ...attempt,
    wireBody: await original.prepareBody!(attempt),
  };
  await original.submit(prepared);
  await wire().submit(JSON.parse(JSON.stringify(prepared)));
  expect(protocolProof).toHaveBeenCalledTimes(1);
  expect(signAddData).not.toHaveBeenCalled();
  expect(sent[0]!.body).toBe(sent[1]!.body);
  expect(JSON.parse(String(sent[0]!.body)).rows[0].signature).toBe(signature);
  expect(sent[0]!.headers).not.toEqual(sent[1]!.headers);

  for (const status of [400, 408, 413, 426, 429, 503]) {
    reply = () => new Response(null, { status });
    await expect(original.submit(prepared)).rejects.toMatchObject({
      name: "AmbiguousRegistryReplyError",
    });
  }
  reply = () => Response.json({ code: "deployment-mismatch" }, { status: 426 });
  await expect(original.submit(prepared)).rejects.toMatchObject({
    name: "AmbiguousRegistryReplyError",
  });
  reply = () =>
    Response.json(
      { code: "batch_lock_limit", lockedScopes: 30, limit: 24 },
      { status: 422 },
    );
  await expect(original.submit(prepared)).rejects.toMatchObject({
    name: "RegistryBatchLockLimitError",
    lockedScopes: 30,
    limit: 24,
  });
  for (const [status, code] of [
    [410, "scope-retired"],
    [403, "writer-unauthorised"],
  ] as const) {
    reply = () => Response.json({ code }, { status });
    await expect(original.submit(prepared)).rejects.toMatchObject({
      name: "GatewayPublicationRefusedError",
      status,
      code,
    });
  }

  const legacy = "pdpp.fixture~0123456789abcdef";
  const cutover = {
    control: { ...control, scope: legacy, position: 1 },
    head: { ...control, scope: `${legacy}.~log`, position: 7 },
  };
  const basis = { ...attempt, cutover };
  const genesis = { ...basis, wireBody: await original.prepareBody!(basis) };
  expect(JSON.parse(genesis.wireBody).replication.cutover.head).toEqual({
    scope: cutover.head.scope,
    version: "7",
    dataHash: zeroHash,
    metadataHash: zeroHash,
  });
  reply = () =>
    Response.json(
      { code: "replication_cutover_basis_changed" },
      { status: 409 },
    );
  await expect(original.submit(genesis)).rejects.toMatchObject({
    code: "legacy-head-moved",
  });
  reply = () =>
    Response.json(
      { code: "replication_cutover_not_finalized" },
      { status: 409 },
    );
  await expect(original.submit(genesis)).rejects.toMatchObject({
    code: "legacy-head-not-finalized",
  });
  reply = () =>
    Response.json({ code: "replication_slot_conflict" }, { status: 409 });
  await expect(original.submit(genesis)).resolves.toBeUndefined();
});
