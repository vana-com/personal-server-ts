import { expect, it } from "vitest";
import {
  gatewayGrantLiveness,
  parseGatewayGrantDeadline,
} from "./gateway-grant.js";

function checkGrantExpiry(expiresAt: string, now: number) {
  return gatewayGrantLiveness(
    { expiresAt, revokedAt: null, expired: false, status: "confirmed" },
    now,
  );
}

it.each([
  undefined,
  "",
  "abc",
  "2020-01-01",
  "-1",
  "Infinity",
  "9".repeat(400),
  1900000000,
  Number.NaN,
])("rejects malformed deadlines (%j)", (value) => {
  expect(parseGatewayGrantDeadline(value)).toBeUndefined();
});

it.each([null, "0"])(
  "recognizes explicit perpetual deadlines (%j)",
  (value) => {
    expect(parseGatewayGrantDeadline(value)).toBeNull();
  },
);

it.each(["2026-12-03T12:00:00.123456Z", "2026-12-03T13:00:00.123001+01:00"])(
  "keeps a fractional deadline live at the preceding millisecond (%s)",
  (expiresAt) => {
    const beforeExpiry = Date.parse("2026-12-03T12:00:00.123Z");
    expect(checkGrantExpiry(expiresAt, beforeExpiry)).toEqual({
      status: "live",
      unixSeconds: 1796299200n,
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
