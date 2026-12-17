/** The same cases run against the real keeper: tests/api.rs. */

import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { test } from "node:test";
import type {
  OwnerHandoff,
  PersonKeeper,
  RefusalReason,
  SessionEnd,
} from "../../src/contracts/index.js";
import {
  createFakeFrontKeeper,
  createFakeHost,
} from "../../src/testing/fake-host.js";

type Outcome = "ok" | RefusalReason;
interface Step {
  op: "ready" | "refuse";
  session: "own" | "other";
  reason?: "bad-secret" | "failed";
  answer: Outcome;
}
interface Case {
  name: string;
  before: Step[];
  during: Step[];
  late: Step[];
  front: Outcome;
  end: SessionEnd | null;
}
const { cases } = JSON.parse(
  readFileSync(
    new URL("../vectors/person-answers.json", import.meta.url),
    "utf8",
  ),
) as { cases: Case[] };

const secret: OwnerHandoff = {
  v: 1,
  owner: `0x${"11".repeat(20)}`,
  chainId: 14800,
  epoch: 1,
  serverAddress: `0x${"22".repeat(20)}`,
  serverPublicKey: "0x04",
  secretVersion: 1,
  secret: "0x01",
  positions: [],
};

const outcome = (call: Promise<unknown>): Promise<Outcome> =>
  call.then(
    () => "ok",
    (error: { reason: RefusalReason }) => error.reason,
  );

for (const { name, before, during, late, front, end } of cases) {
  test(name, { timeout: 5000 }, async (t) => {
    let keeper!: PersonKeeper;
    const host = createFakeHost({
      handoffTimeoutMs: 1_500,
      person: (own) => void (keeper = own),
    });
    const slot = await host.start();
    t.after(() => host.stop(slot.slotId));
    const run = async (steps: Step[], own?: string) => {
      for (const { op, session: whose, reason, answer } of steps) {
        const id = whose === "own" ? own : "other";
        assert.ok(id);
        const call =
          op === "ready" ? keeper.ready(id) : keeper.refuse(id, reason!);
        assert.equal(await outcome(call), answer, `${op} ${whose}`);
      }
    };

    await run(before);
    const assigned = outcome(
      createFakeFrontKeeper({ host }).assign({ slot, secret }),
    );
    const { session } = await keeper.assignment();
    const alive = Symbol("alive");
    const ended = () =>
      Promise.race([
        session.closed.then(({ reason }) => reason),
        new Promise((resolve) => setTimeout(resolve, 100, alive)),
      ]);
    await run(during, session.sessionId);
    assert.equal(await assigned, front);
    if (front !== "ok") await session.closed;
    await run(late, session.sessionId);
    assert.equal(await ended(), end ?? alive);
  });
}
