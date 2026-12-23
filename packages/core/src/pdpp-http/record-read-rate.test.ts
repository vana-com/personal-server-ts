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

  it("keeps the map bounded and never resets a depleted grant", () => {
    const now = 0;
    const take = recordReadGrantLimiter(
      { burstRequests: 2, requestsPerSecond: 1, maxGrants: 2 },
      () => now,
    );
    expect(take("grant-a")).toBeNull();
    expect(take("grant-a")).toBeNull(); // a: empty
    expect(take("grant-b")).toBeNull(); // b: one left
    // c takes b's slot (closest to full); the empty grant keeps its debt.
    expect(take("grant-c")).toBeNull();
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

  it("never refuses a new grant because the table is full", () => {
    let now = 0;
    const take = recordReadGrantLimiter(
      { burstRequests: 10, requestsPerSecond: 1, maxGrants: 50 },
      () => now,
    );
    // 50 incumbents, each slightly spent, none of them recovering fast enough.
    for (let g = 0; g < 50; g++) expect(take(`inc-${g}`)).toBeNull();
    for (let g = 0; g < 200; g++) {
      now += 10;
      expect(take(`new-${g}`)).toBeNull();
    }
  });

  it("forgives a new grant's admission only the smallest debt in the table", () => {
    const now = 0;
    const take = recordReadGrantLimiter(
      { burstRequests: 10, requestsPerSecond: 1, maxGrants: 2 },
      () => now,
    );
    for (let i = 0; i < 10; i++) take("empty"); // 10 behind
    for (let i = 0; i < 3; i++) take("light"); // 3 behind
    expect(take("new")).toBeNull(); // evicts "light", not "empty"
    expect(take("empty")).toBe(1);
  });
});
