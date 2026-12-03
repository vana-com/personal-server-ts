import { expect, it } from "vitest";
import { requestedCountGrade } from "./pdpp-record-query.js";

it("does not opt in to a count from a malformed Prefer value", () => {
  expect(requestedCountGrade("count=exact=unused")).toBe("none");
  expect(requestedCountGrade("count=estimated=")).toBe("none");
  expect(requestedCountGrade("count=exact=unused, count=estimated")).toBe(
    "estimated",
  );
  expect(requestedCountGrade("respond-async, CoUnT = exact")).toBe("exact");
});
