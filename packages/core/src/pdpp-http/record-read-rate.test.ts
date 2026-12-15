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
    expect(take("grant-b")).toBe(1);
    expect(take("grant-a")).toBe(1);
    now = 60_000;
    expect(take("grant-b")).toBeNull();
    expect(take("grant-a")).toBe(1);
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

  it("admits a new grant when every held bucket is busy but recovered", () => {
    // Each grant polls every 200 ms and spends one token; at 10 per second
    // each bucket refills before the next poll. Before, a poll inside the
    // idle window kept the bucket for good and the table stayed full.
    let now = 0;
    const take = recordReadGrantLimiter(
      { burstRequests: 10, requestsPerSecond: 10, maxGrants: 2 },
      () => now,
    );
    for (let i = 0; i < 5; i++) {
      now = i * 200;
      expect(take("grant-a")).toBeNull();
      expect(take("grant-b")).toBeNull();
    }
    now = 1_000;
    expect(take("grant-c")).toBeNull();
  });

  it("does not let refused requests keep a bucket from recovering", () => {
    let now = 0;
    const take = recordReadGrantLimiter(
      { burstRequests: 1, requestsPerSecond: 1, maxGrants: 1 },
      () => now,
    );
    expect(take("grant-a")).toBeNull();
    // A keeps asking while refused, once a second for a minute.
    for (now = 100; now < 60_000; now += 900) {
      take("grant-a");
    }
    now = 61_000;
    // Its balance recovered a second after its last admitted read, so a new
    // grant gets the slot even though A asked a moment ago.
    expect(take("grant-b")).toBeNull();
  });

  it("tells a refused new grant when the first held bucket recovers", () => {
    let now = 0;
    const take = recordReadGrantLimiter(
      { burstRequests: 10, requestsPerSecond: 1, maxGrants: 2 },
      () => now,
    );
    for (let i = 0; i < 10; i++) expect(take("grant-a")).toBeNull(); // empty: 10 s
    for (let i = 0; i < 4; i++) expect(take("grant-b")).toBeNull(); // 4 s behind
    expect(take("grant-c")).toBe(4);
    now = 4_000;
    expect(take("grant-c")).toBeNull();
  });

  it("does not report an idle window as the wait for a free slot", () => {
    let now = 0;
    const take = recordReadGrantLimiter(
      { burstRequests: 1, requestsPerSecond: 1, maxGrants: 1 },
      () => now,
    );
    expect(take("grant-a")).toBeNull();
    // The default idle window is 60 s; the slot frees in 1 s.
    expect(take("grant-b")).toBe(1);
  });
});
