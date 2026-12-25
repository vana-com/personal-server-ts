import { expect, it } from "vitest";
import { writeSessionBearerToken } from "./authorize.js";

it("reads write-session Bearer credentials regardless of scheme casing", () => {
  const request = (authorization: string) =>
    new Request("https://example.test/write", { headers: { authorization } });

  expect(writeSessionBearerToken(request("bEaReR fixture"))).toBe("fixture");
  expect(writeSessionBearerToken(request("Bearer fixture"))).toBe("fixture");
  expect(writeSessionBearerToken(request("Basic fixture"))).toBeNull();
});
