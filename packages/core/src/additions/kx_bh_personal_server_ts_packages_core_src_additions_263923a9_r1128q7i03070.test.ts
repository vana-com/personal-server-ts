import assert from "node:assert/strict";
import { test } from "vitest";
import { AdditionsBudget, readBoundedResponse } from "./budget.js";

test("a response arriving after cancellation still gives up its body stream", async () => {
  const signal = new AbortController();
  const cause = new Error("requested cancellation");
  signal.abort(cause);
  const reasons: unknown[] = [];
  const body = new ReadableStream<Uint8Array>({
    cancel(reason) {
      reasons.push(reason);
    },
  });
  await assert.rejects(
    readBoundedResponse(
      new Response(body),
      new AdditionsBudget(1024, undefined, signal.signal),
    ),
    (error: unknown) => error === cause,
  );
  assert.deepEqual(reasons, [cause]);
  assert.equal(body.locked, false);
});

test("a completed bounded body still returns its bytes", async () => {
  const bytes = await readBoundedResponse(
    new Response("ok"),
    new AdditionsBudget(64),
  );
  assert.equal(new TextDecoder().decode(bytes), "ok");
});
