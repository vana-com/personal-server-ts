import { setImmediate as nextTurn } from "node:timers/promises";
import {
  McpOAuthAuthorizationError,
  McpOAuthConflictError,
} from "@opendatalabs/personal-server-ts-core/mcp";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { HostedSignIn } from "./hosted-sign-in.js";
import {
  approval,
  approvedSignIn,
  GRANTS,
  openFrontDoor,
  OTHER_OWNER,
  OWNER,
  redemption,
  renewal,
  setEra,
  signedIn,
  startSignIn,
} from "./sign-in.test-utils.js";
import type { StateTable } from "./state-table.js";

const TIMEOUT_MS = 60_000;
/** Rounds share nothing but the table, so many can run side by side. */
const AT_ONCE = 25;
const WEEK_MS = 7 * 24 * 60 * 60 * 1000;

/**
 * Two front doors on one table, doing two things at once, `rounds` times. Each
 * race with two possible winners must have had both, or it proved nothing.
 */
export function describeSignInRaces(
  name: string,
  open: () => Promise<StateTable>,
  { rounds = 1000, timeout = TIMEOUT_MS } = {},
): void {
  describe(`sign-in races: ${name}`, { timeout }, () => {
    let table: StateTable;
    let a: HostedSignIn;
    let b: HostedSignIn;
    let gracefulA: HostedSignIn;
    let gracefulB: HostedSignIn;
    let laterA: HostedSignIn;
    let laterB: HostedSignIn;
    const nonces = new Set<string>();
    let written = 0;

    beforeAll(async () => {
      table = watched(interleaved(await open()));
      await setEra(table, 1);
      const now = () => new Date(Date.now() + WEEK_MS);
      const refreshGraceSeconds = 60;
      a = openFrontDoor(table);
      b = openFrontDoor(table);
      gracefulA = openFrontDoor(table, { refreshGraceSeconds });
      gracefulB = openFrontDoor(table, { refreshGraceSeconds });
      laterA = openFrontDoor(table, { refreshGraceSeconds, now });
      laterB = openFrontDoor(table, { refreshGraceSeconds, now });
    });

    function watched(inner: StateTable): StateTable {
      return {
        ...inner,
        write: (ops) => {
          for (const op of ops)
            if (op.op === "put") {
              written++;
              const nonce = op.item.body.subarray(1, 13);
              nonces.add(Buffer.from(nonce).toString("hex"));
            }
          return inner.write(ops);
        },
      };
    }

    /** Runs the rounds and counts how each one ended. */
    async function race(round: () => Promise<string>) {
      const endings: Record<string, number> = {};
      for (let done = 0; done < rounds; done += AT_ONCE) {
        const size = Math.min(AT_ONCE, rounds - done);
        const batch = await Promise.all(Array.from({ length: size }, round));
        for (const ending of batch)
          endings[ending] = (endings[ending] ?? 0) + 1;
      }
      return endings;
    }

    it("admits only one contender for the final call", async () => {
      let id = 0;
      const ttl = Math.ceil(Date.now() / 1000) + 3600;
      await race(async () => {
        const key = { pk: "count", sk: String(++id) };
        const results = await Promise.all([
          table.add(key, 1, 1, ttl),
          table.add(key, 1, 1, ttl),
        ]);
        expect(results).toContain(null);
        expect(results).toContain(1);
        return "counted";
      });
    });

    it("redeem against redeem: one pair", async () => {
      const endings = await race(async () => {
        const { code } = await approvedSignIn(a);
        const results = await together(
          a.redeem(redemption(code)),
          b.redeem(redemption(code)),
        );
        return winners(results);
      });
      expect(endings).toEqual(eitherWins());
    });

    it("redeem against revoke: always revoked", async () => {
      const endings = await race(async () => {
        const { code, connectionId } = await approvedSignIn(a);
        const [redeemed, revoked] = await together(
          a.redeem(redemption(code)),
          b.revoke(connectionId),
        );
        expect(revoked.ok).toBe(true);
        await expectRevoked(connectionId);
        if (!redeemed.ok) return "revoke first";
        await expectNoUse(redeemed.value);
        return "redeem first";
      });
      expect(Object.keys(endings).sort()).toEqual([
        "redeem first",
        "revoke first",
      ]);
    });

    it("refresh against revoke: always revoked", async () => {
      for (const [x, y] of [
        [a, b],
        [gracefulA, gracefulB],
      ] as const) {
        const endings = await race(async () => {
          const { pair, connectionId } = await signedIn(x);
          const [refreshed, revoked] = await together(
            x.refresh(renewal(pair)),
            y.revoke(connectionId),
          );
          expect(revoked.ok).toBe(true);
          await expectRevoked(connectionId);
          await expectNoUse(pair);
          if (!refreshed.ok) return "revoke first";
          await expectNoUse(refreshed.value);
          return "refresh first";
        });
        expect(Object.keys(endings).sort()).toEqual([
          "refresh first",
          "revoke first",
        ]);
      }
    });

    it("a replayed old refresh token against revoke: always revoked", async () => {
      await race(async () => {
        const { pair, connectionId } = await signedIn(a);
        const next = await a.refresh(renewal(pair));
        const [replayed, revoked] = await together(
          a.refresh(renewal(pair)),
          b.revoke(connectionId),
        );
        expect([replayed.ok, revoked.ok]).toEqual([false, true]);
        await expectRevoked(connectionId);
        await expectNoUse(next);
        return "revoked";
      });
    });

    it("two refreshes, grace off: one pair, and its chain ends", async () => {
      const endings = await race(async () => {
        const { pair } = await signedIn(a);
        const results = await together(
          a.refresh(renewal(pair)),
          b.refresh(renewal(pair)),
        );
        const next = results.flatMap((r) => (r.ok ? [r.value] : []))[0]!;
        expect(await b.resolve(next.accessToken)).not.toBeNull();
        expect((await settle(b.refresh(renewal(next)))).ok).toBe(false);
        return winners(results);
      });
      expect(endings).toEqual(eitherWins());
    });

    it("two refreshes, with grace: the same pair, which goes on", async () => {
      await race(async () => {
        const { pair } = await signedIn(gracefulA);
        const [first, second] = await Promise.all([
          gracefulA.refresh(renewal(pair)),
          gracefulB.refresh(renewal(pair)),
        ]);
        expect(second.refreshToken).toBe(first.refreshToken);
        expect(second.accessToken).toBe(first.accessToken);
        await gracefulB.refresh(renewal(first));
        return "same";
      });
    });

    it("several rotations in a row, every reply lost once", async () => {
      await race(async () => {
        const { pair, connectionId } = await signedIn(gracefulA);
        const pairs = [pair];
        for (let turn = 0; turn < 4; turn++) {
          const current = renewal(pairs.at(-1)!);
          const doors = [gracefulA, gracefulB, gracefulA];
          const results = await Promise.all(
            doors.map((door) => door.refresh(current)),
          );
          expect(new Set(results.map((r) => r.refreshToken)).size).toBe(1);
          pairs.push(results[0]!);
        }
        expect(new Set(pairs.map((p) => p.refreshToken)).size).toBe(5);
        const works = await Promise.all(
          pairs.map(async (p) => !!(await gracefulB.resolve(p.accessToken))),
        );
        expect(works).toEqual([false, false, false, true, true]);
        // A late copy of the first request ends the chain.
        const late = await settle(gracefulB.refresh(renewal(pair)));
        expect(late.ok).toBe(false);
        const last = await settle(gracefulA.refresh(renewal(pairs.at(-1)!)));
        expect(last.ok).toBe(false);
        expect(
          (await gracefulA.getConnection(connectionId))?.connection.status,
        ).toBe("approved");
        return "ended";
      });
    });

    it("a lost reply, grace off: signing in again is the only way", async () => {
      await race(async () => {
        const { code, pair } = await signedIn(a);
        const [again, lost] = await together(
          b.redeem(redemption(code)),
          a.refresh(renewal(pair)),
        );
        expect([again.ok, lost.ok]).toEqual([false, true]);
        expect((await settle(b.refresh(renewal(pair)))).ok).toBe(false);
        return "signed out";
      });
    });

    it("expired credentials: nobody wins", async () => {
      await race(async () => {
        const { code, connectionId } = await approvedSignIn(a);
        const { pair } = await signedIn(a);
        const results = await together(
          laterA.refresh(renewal(pair)),
          laterB.refresh(renewal(pair)),
          laterA.redeem(redemption(code)),
          laterB.redeem(redemption(code)),
          laterB.revoke(connectionId),
        );
        expect(results.map(({ ok }) => ok)).toEqual([
          false,
          false,
          false,
          false,
          true,
        ]);
        return "none";
      });
    });

    it("two owners approve one sign-in: one gets it", async () => {
      const endings = await race(async () => {
        const { authorizationId, connectionId } = await startSignIn(a);
        const results = await together(
          a.approve(approval(authorizationId, OWNER)),
          b.approve(approval(authorizationId, OTHER_OWNER)),
        );
        const ending = winners(results);
        const { binding } = (await b.getConnection(connectionId))!;
        expect(binding?.owner).toBe(ending === "first" ? OWNER : OTHER_OWNER);
        return ending;
      });
      expect(endings).toEqual(eitherWins());
    });

    it("two different widenings: one, and no access is dropped", async () => {
      const endings = await race(async () => {
        const { connectionId, pair } = await signedIn(a);
        const wider = ["0xb", "0xc"].map((grantId) => [
          ...GRANTS,
          { grantId, scopes: ["x.y"] },
        ]);
        const [first, second, refreshed] = await together(
          a.widen({ connectionId, grants: wider[0]! }),
          b.widen({ connectionId, grants: wider[1]! }),
          b.refresh(renewal(pair)),
        );
        // The refresh in between is kept, and costs nobody the widening.
        expect(refreshed.ok).toBe(true);
        const ending = winners([first, second]);
        const { connection } = (await a.getConnection(connectionId))!;
        expect(connection.grants).toEqual(wider[ending === "first" ? 0 : 1]);
        return ending;
      });
      expect(endings).toEqual(eitherWins());
    });

    it("widen and ask for access against revoke: always revoked", async () => {
      await race(async () => {
        const { connectionId, pair } = await signedIn(a);
        const grants = [...GRANTS, { grantId: "0xb", scopes: ["x.y"] }];
        const [, , revoked] = await together(
          a.widen({ connectionId, grants }),
          b.requestAccess({ connectionId, scopes: ["z.w"] }),
          b.revoke(connectionId),
        );
        expect(revoked.ok).toBe(true);
        await expectRevoked(connectionId);
        await expectNoUse(pair);
        return "revoked";
      });
    });

    afterAll(() => {
      expect(written).toBeGreaterThan(rounds);
      expect(nonces.size).toBe(written);
    });

    async function expectRevoked(connectionId: string) {
      const stored = await b.getConnection(connectionId);
      expect(stored?.connection.status).toBe("revoked");
    }
    async function expectNoUse(pair: Awaited<ReturnType<typeof a.refresh>>) {
      expect(await a.resolve(pair.accessToken)).toBeNull();
      expect(await gracefulB.resolve(pair.accessToken)).toBeNull();
      expect((await settle(b.refresh(renewal(pair)))).ok).toBe(false);
      expect((await settle(gracefulA.refresh(renewal(pair)))).ok).toBe(false);
    }
  });
}

type Settled<T> = { ok: true; value: T } | { ok: false };

/** Only a refusal counts as losing; anything else fails the test. */
async function settle<T>(attempt: Promise<T>): Promise<Settled<T>> {
  try {
    return { ok: true, value: await attempt };
  } catch (err) {
    if (
      err instanceof McpOAuthAuthorizationError ||
      err instanceof McpOAuthConflictError
    )
      return { ok: false };
    throw err;
  }
}

function together<T extends unknown[]>(
  ...attempts: { [K in keyof T]: Promise<T[K]> }
): Promise<{ [K in keyof T]: Settled<T[K]> }> {
  return Promise.all(attempts.map(settle)) as never;
}

function winners(results: Settled<unknown>[]): string {
  const won = results.flatMap(({ ok }, i) => (ok ? [i] : []));
  expect(won).toHaveLength(1);
  return won[0] === 0 ? "first" : "second";
}

function eitherWins() {
  return { first: expect.any(Number), second: expect.any(Number) };
}

/** Lets a random number of event loop turns pass around each call. */
function interleaved(table: StateTable): StateTable {
  const pause = async () => {
    for (let turns = Math.floor(Math.random() * 4); turns > 0; turns--)
      await nextTurn();
  };
  const slowly = async <T>(call: () => Promise<T>): Promise<T> => {
    await pause();
    try {
      return await call();
    } finally {
      await pause();
    }
  };
  return {
    get: (key) => slowly(() => table.get(key)),
    query: (pk, skPrefix) => slowly(() => table.query(pk, skPrefix)),
    write: (ops) => slowly(() => table.write(ops)),
    add: (...args) => slowly(() => table.add(...args)),
  };
}
