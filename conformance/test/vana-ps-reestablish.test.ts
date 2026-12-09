// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The owner's re-establishment of restored history is one ordinary owner POST. It passes the case's dispositions
// through, reads the owner token at each use, and says only whether the server reports its history current.

import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import test from "node:test";
import { reestablishAfterRestore } from "../src/vana-ps-reestablish.ts";

interface Seen { readonly method: string | undefined; readonly url: string | undefined; readonly authorization: string | undefined; readonly body: unknown }

async function serve(status: number, answer: unknown): Promise<{ baseUrl: string; seen: Seen[]; close: () => Promise<void> }> {
  const seen: Seen[] = [];
  const read = async (request: IncomingMessage) => {
    const chunks: Buffer[] = [];
    for await (const chunk of request) chunks.push(chunk as Buffer);
    return JSON.parse(Buffer.concat(chunks).toString("utf8") || "null") as unknown;
  };
  const server: Server = createServer((request, response) => {
    void read(request).then((body) => {
      seen.push({ method: request.method, url: request.url, authorization: request.headers.authorization, body });
      response.writeHead(status, { "content-type": "application/json" });
      response.end(JSON.stringify(answer));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    baseUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    seen,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

test("it posts the dispositions to the owner route with the owner token and is acknowledged on current:true", async () => {
  const server = await serve(200, { current: true });
  try {
    const member = reestablishAfterRestore({ baseUrl: server.baseUrl, ownerToken: async () => "owner-1" });
    const answer = await member.reestablishAfterRestore({ g1: "keep" }, "delete");
    assert.deepEqual(answer, { acknowledged: true, status: 200 });
    assert.deepEqual(server.seen, [{
      method: "POST",
      url: "/pdpp/v1/owner/lifecycle/reestablish",
      authorization: "Bearer owner-1",
      body: { dispositions: { g1: "keep" }, disposition: "delete" },
    }]);
  } finally {
    await server.close();
  }
});

test("the owner token is read at each use, so a new boot credential is never stale", async () => {
  const server = await serve(200, { current: true });
  try {
    let token = "boot-1";
    const member = reestablishAfterRestore({ baseUrl: server.baseUrl, ownerToken: async () => token });
    await member.reestablishAfterRestore({}, "keep");
    token = "boot-2";
    await member.reestablishAfterRestore({}, "keep");
    assert.deepEqual(server.seen.map((entry) => entry.authorization), ["Bearer boot-1", "Bearer boot-2"]);
  } finally {
    await server.close();
  }
});

test("a refusal, a 200 that is not current, or a 503 is not acknowledged and carries its status", async () => {
  for (const [status, body] of [[400, { error: "disposition_required" }], [200, { current: false }], [503, { error: "temporarily_unavailable" }]] as const) {
    const server = await serve(status, body);
    try {
      const member = reestablishAfterRestore({ baseUrl: server.baseUrl, ownerToken: async () => "owner" });
      assert.deepEqual(await member.reestablishAfterRestore({}, "keep"), { acknowledged: false, status });
    } finally {
      await server.close();
    }
  }
});

test("without an owner token nothing is sent and the answer is not acknowledged", async () => {
  const server = await serve(200, { current: true });
  try {
    const member = reestablishAfterRestore({ baseUrl: server.baseUrl, ownerToken: async () => null });
    assert.deepEqual(await member.reestablishAfterRestore({}, "keep"), { acknowledged: false, status: 0 });
    assert.equal(server.seen.length, 0);
  } finally {
    await server.close();
  }
});
