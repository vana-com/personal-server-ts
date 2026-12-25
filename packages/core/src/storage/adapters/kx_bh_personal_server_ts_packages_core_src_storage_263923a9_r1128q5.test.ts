import assert from "node:assert/strict";
import { settleFailure } from "./throttle.js";

test("a body's cleanup failure does not hide the storage response", async () => {
  let cancels = 0;
  const body = new ReadableStream({
    cancel() {
      cancels++;
      return Promise.reject(new Error("cleanup failed"));
    },
  });
  assert.equal(
    await settleFailure(new Response(body, { status: 404 })),
    undefined,
  );
  assert.equal(cancels, 1);
});
