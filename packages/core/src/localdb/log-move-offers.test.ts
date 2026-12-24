import { describe, expect, it } from "vitest";

import { createMoveOffers } from "./log-move-offers.js";
import type { SeedReplicationLifetimeResult } from "./replication-host.js";

const MINUTE = 60_000;
const notFinal: SeedReplicationLifetimeResult = {
  kind: "retry",
  code: "legacy-head-not-finalized",
};
const refused: SeedReplicationLifetimeResult = {
  kind: "refused",
  code: "not-qualified",
};

function fixture(
  answers: Record<string, SeedReplicationLifetimeResult | Error>,
) {
  let now = 0;
  let stopped = false;
  const asked: string[] = [];
  const errors: string[] = [];
  const offers = createMoveOffers({
    unmoved: async () => Object.keys(answers),
    offer: async ({ connectionId, seedReplicationLifetime }) => {
      await seedReplicationLifetime({ connectionId });
    },
    seed: async ({ connectionId }) => {
      asked.push(connectionId);
      const answer = answers[connectionId]!;
      if (answer instanceof Error) throw answer;
      return answer;
    },
    now: () => now,
    stopped: () => stopped,
    onError: (id) => errors.push(id),
  });
  return {
    answers,
    errors,
    offers,
    stop: () => (stopped = true),
    /** The sources asked by one pass at this minute. */
    async at(minute: number) {
      now = minute * MINUTE;
      asked.length = 0;
      await offers();
      return [...asked];
    },
  };
}

describe("move offers", () => {
  it("offers a source again after a wait that doubles, until it moves", async () => {
    const f = fixture({ a: notFinal });
    expect(await f.at(0)).toEqual(["a"]);
    expect(await f.at(0.5)).toEqual([]);
    expect(await f.at(1)).toEqual(["a"]);
    expect(await f.at(2)).toEqual([]);
    expect(await f.at(3)).toEqual(["a"]);
    f.answers.a = {
      kind: "activated",
      connectionId: "a",
      lifetime: "b",
      report: null,
    };
    expect(await f.at(7)).toEqual(["a"]);
    expect(await f.at(500)).toEqual([]);
  });

  it("never waits longer than an hour", async () => {
    const f = fixture({ a: notFinal });
    for (let minute = 0; minute < 600; minute++) await f.at(minute);
    const asked: number[] = [];
    for (let minute = 600; minute < 780; minute++)
      if ((await f.at(minute)).length) asked.push(minute);
    expect(asked).toHaveLength(3);
    expect(asked[1]! - asked[0]!).toBe(60);
  });

  it("does not offer a refused source again", async () => {
    const f = fixture({ a: refused });
    expect(await f.at(0)).toEqual(["a"]);
    expect(await f.at(10_000)).toEqual([]);
  });

  it("offers the other sources when one fails, and the failed one later", async () => {
    const f = fixture({ a: new Error("offline"), b: refused });
    expect(await f.at(0)).toEqual(["a", "b"]);
    expect(f.errors).toEqual(["a"]);
    expect(await f.at(1)).toEqual(["a"]);
  });

  it("joins a pass that is running and stops when closed", async () => {
    const f = fixture({ a: notFinal, b: notFinal });
    const first = f.offers();
    expect(f.offers()).toBe(first);
    await first;
    f.stop();
    expect(await f.at(100)).toEqual([]);
  });
});
