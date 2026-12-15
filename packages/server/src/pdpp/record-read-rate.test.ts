import { describe, expect, it } from "vitest";
import { recordReadGrantLimiter } from "./record-read-rate.js";

describe("per-grant record read limiter", () => {
  it("admits a burst, returns a whole-second retry, then refills", () => {
    let now = 0;
    const take = recordReadGrantLimiter(
      { burstRequests: 2, requestsPerSecond: 1 },
      () => now,
    );
    expect(take("grant-a")).toBeNull();
    expect(take("grant-a")).toBeNull();
    expect(take("grant-a")).toBe(1);
    now = 500;
    expect(take("grant-a")).toBe(1);
    now = 1_000;
    expect(take("grant-a")).toBeNull();
    expect(take("grant-a")).toBe(1);
  });

  it("does not share capacity across grants or credit a backward clock", () => {
    let now = 10_000;
    const take = recordReadGrantLimiter(
      { burstRequests: 1, requestsPerSecond: 25 },
      () => now,
    );
    expect(take("grant-a")).toBeNull();
    expect(take("grant-a")).toBe(1);
    expect(take("grant-b")).toBeNull();
    now = 9_000;
    expect(take("grant-a")).toBe(1);
    now = 10_040;
    expect(take("grant-a")).toBeNull();
  });

  it("keeps the map bounded without resetting busy grants", () => {
    let now = 0;
    const take = recordReadGrantLimiter(
      { burstRequests: 1, requestsPerSecond: 1, maxGrants: 1 },
      () => now,
    );
    expect(take("grant-a")).toBeNull();
    expect(take("grant-b")).toBe(60);
    expect(take("grant-a")).toBe(1);
    now = 60_000;
    expect(take("grant-b")).toBeNull();
    expect(take("grant-a")).toBe(60);
  });

  it("retires idle full buckets to admit a new grant when the map is full", () => {
    let now = 0;
    const take = recordReadGrantLimiter(
      { burstRequests: 1, requestsPerSecond: 1, maxGrants: 1 },
      () => now,
    );
    expect(take("grant-a")).toBeNull();
    now = 61_000;
    expect(take("grant-b")).toBeNull();
  });
});
