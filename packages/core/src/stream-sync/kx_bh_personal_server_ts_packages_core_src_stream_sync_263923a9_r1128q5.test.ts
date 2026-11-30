import { expect, it } from "vitest";
import { throttleOf } from "./storage-retry.js";

it("keeps the full retry-after number from a storage throttle response", () => {
  const response = (body: string) =>
    new Error(`Storage upload failed: 429 ${body}`);
  expect(throttleOf(response('{"retryAfter":1e2}'))).toEqual({
    status: 429,
    retryAfterMs: 100_000,
  });
  expect(throttleOf(response('{"retryAfter":"2.5","detail":"wait"}'))).toEqual({
    status: 429,
    retryAfterMs: 2_500,
  });
  expect(throttleOf(response('{"retryAfter":"1 second"}'))).toEqual({
    status: 429,
  });
});
