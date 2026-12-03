import { expect, it } from "vitest";
import { checkGrantExpiry } from "./expiry.js";

it.each(["2026-12-03T12:00:00.123456Z", "2026-12-03T13:00:00.123001+01:00"])(
  "keeps a fractional deadline live at the preceding millisecond (%s)",
  (expiresAt) => {
    const beforeExpiry = Date.parse("2026-12-03T12:00:00.123Z");
    expect(checkGrantExpiry(expiresAt, beforeExpiry)).toEqual({
      status: "live",
    });
    expect(checkGrantExpiry(expiresAt, beforeExpiry + 1)).toEqual({
      status: "expired",
      expiryMs: beforeExpiry + 1,
    });
  },
);

it("expires at the exact millisecond when the extra fractional digits are zero", () => {
  const expiryMs = Date.parse("2026-12-03T12:00:00.123Z");
  expect(checkGrantExpiry("2026-12-03T12:00:00.123000Z", expiryMs)).toEqual({
    status: "expired",
    expiryMs,
  });
});
