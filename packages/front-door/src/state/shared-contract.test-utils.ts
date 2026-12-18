import { LIMITS } from "../front/limits.js";
import { createSharedLimiter } from "../front/shared-limits.js";
import { createDailyLimit } from "./limits.js";
import { PositionConflict } from "../front/positions.js";
import { createStoredPositions } from "./positions.js";
import { createActivity } from "./activity.js";
import { ownerPk } from "./lookup.js";
import { describe, expect, it } from "vitest";
import { UnreadableRecordError } from "./record-codec.js";
import {
  CODEC,
  KEYS,
  OWNER,
  openFrontDoor,
  setEra,
  signedIn,
  startSignIn,
  approvedSignIn,
  approval,
  renewal,
  redemption,
} from "./sign-in.test-utils.js";
import { type StateTable, type Item, keyOf } from "./state-table.js";

export function describeSharedState(
  name: string,
  open: () => Promise<StateTable>,
) {
  describe(`shared records: ${name}`, () => {
    it("authenticates the revision and location of owner links too", async () => {
      const table = await open();
      await setEra(table, 1);
      const door = openFrontDoor(table);
      const { connectionId } = await signedIn(door);
      const pk = ownerPk(KEYS.lookup, OWNER);
      const link = (await table.get({ pk, sk: "C#" + connectionId }))!;
      for (const changed of [
        { ...link, rev: link.rev + 1 },
        { ...link, sk: "C#other" },
      ]) {
        await table.write([{ op: "put", if: "always", item: changed }]);
        await expect(door.ownerConnections(OWNER)).rejects.toBeInstanceOf(
          UnreadableRecordError,
        );
        await table.write([{ op: "delete", key: changed }]);
      }
    });

    it("retains the furthest position across simultaneous saves, isolated by epoch", async () => {
      const table = await open();
      const a = createStoredPositions(table, CODEC, KEYS.lookup);
      const b = createStoredPositions(table, CODEC, KEYS.lookup);
      const at = (controlVersion: number, logPosition: number) => ({
        connector: "github",
        namespace: "",
        controlVersion,
        logPosition,
      });
      const results = await Promise.allSettled([
        a.save("id:1", at(1, 9)),
        b.save("id:1", at(2, 4)),
        a.save("id:1", at(2, 5)),
      ]);
      expect(results[2]?.status).toBe("fulfilled");
      for (const result of results)
        if (result.status === "rejected")
          expect(result.reason).toBeInstanceOf(PositionConflict);
      await expect(a.save("id:1", at(2, 4))).rejects.toThrow(PositionConflict);
      await expect(b.save("id:1", at(1, 9))).rejects.toThrow(PositionConflict);
      expect(await b.load("id:1", at(1, 1))).toEqual(at(2, 5));
      expect(await a.load("id:2", at(1, 1))).toBeNull();
    });

    it("refuses a conflicting checkpoint and accepts an identical retry", async () => {
      const table = await open();
      const a = createStoredPositions(table, CODEC, KEYS.lookup);
      const b = createStoredPositions(table, CODEC, KEYS.lookup);
      const at = (digit: string) => ({
        connector: "github",
        namespace: "",
        controlVersion: 1,
        logPosition: 2,
        logHash: "0x" + digit.repeat(64),
      });
      await a.save("id:1", at("1"));
      await b.save("id:1", at("1"));
      await expect(b.save("id:1", at("2"))).rejects.toThrow("Conflicting");
      expect(await a.load("id:1", at("1"))).toEqual(at("1"));
    });

    it("pages every saved source exactly once across namespaces and isolates epochs", async () => {
      const positions = createStoredPositions(await open(), CODEC, KEYS.lookup);
      const names = Array.from({ length: 35 }, (_, i) => ({
        connector: "github",
        namespace: i.toString(16).padStart(16, "0"),
      }));
      for (const source of names)
        await positions.save("id:1", {
          ...source,
          controlVersion: 1,
          logPosition: 1,
        });
      const first = await positions.list("id:1", null);
      expect(first.next).toBeTruthy();
      const second = await positions.list("id:1", first.next);
      expect(second.next).toBeNull();
      expect(
        [...first.sources, ...second.sources].sort((a, b) =>
          a.namespace.localeCompare(b.namespace),
        ),
      ).toEqual(names);
      expect((await positions.list("id:2", null)).sources).toEqual([]);
    });

    it("cannot spend a stale registration bucket after TTL deletion and recreation", async () => {
      const table = await open();
      let now = Date.now();
      const address = "192.0.2.1";
      const limiter = (write: StateTable["write"]) =>
        createSharedLimiter(
          "register",
          LIMITS.register,
          { get: table.get, write },
          CODEC,
          KEYS.lookup,
          () => now,
        );
      const other = limiter(table.write);
      expect(await other.take(address)).toBe(0);
      now += 86400000;
      let expired = false;
      const delayed = limiter(async (ops) => {
        if (!expired) {
          expired = true;
          // Both full buckets were read at revision one. Delete them and
          // spend a token on a second host before the first write arrives.
          await table.write(
            ops.map((op) => ({ op: "delete", key: keyOf(op) })),
          );
          expect(await other.take(address)).toBe(0);
        }
        return table.write(ops);
      });
      expect(await delayed.take(address)).toBe(0);
      for (let used = 2; used < LIMITS.register.source.burst; used++)
        expect(await other.take(address)).toBe(0);
      expect(await other.take(address)).toBeGreaterThan(0);
    });

    it("hides client labels exactly 24 hours after creation without TTL cleanup", async () => {
      const table = await open();
      await setEra(table, 1);
      let now = Date.now();
      const door = openFrontDoor(table, { now: () => new Date(now) });
      const clientId = "mcp-client-" + crypto.randomUUID();
      const record = {
        clientId,
        clientName: "label",
        createdAt: new Date(now).toISOString(),
      };
      await door.clients.create(record);
      now += 86400000 - 1;
      expect(await door.clients.getById(clientId)).toEqual(record);
      now++;
      expect(await door.clients.getById(clientId)).toBeNull();
      expect(
        await table.get({ pk: "N#" + clientId, sk: "client" }),
      ).not.toBeNull();
    });

    it("hides retained connection and owner index rows when their lifetimes end", async () => {
      const table = await open();
      await setEra(table, 1);
      let now = Date.now();
      const door = openFrontDoor(table, { now: () => new Date(now) });
      const pending = await startSignIn(door);
      const { connectionId } = await signedIn(door);
      await door.revoke(connectionId);
      const revokedAt = now;
      now = Date.parse(pending.expiresAt);
      expect.soft(await door.getConnection(pending.connectionId)).toBeNull();
      now = revokedAt + 30 * 86400000 - 1;
      expect(await door.ownerConnections(OWNER)).toHaveLength(1);
      now++;
      expect.soft(await door.getConnection(connectionId)).toBeNull();
      expect(await door.ownerConnections(OWNER)).toEqual([]);
    });

    it("shares 200 calls per UTC day, records first use once and refunds the original day", async () => {
      const table = await open();
      let now = Date.now();
      const start = now;
      const daily = () =>
        createDailyLimit(table, CODEC, KEYS.lookup, () => new Date(now));
      const a = daily(),
        b = daily();
      const first = await a(OWNER);
      const pk = ownerPk(KEYS.lookup, OWNER);
      const key = { pk, sk: "D#" + new Date(now).toISOString().slice(0, 10) };
      const ttl = Math.ceil(now / 1000) + 259200;
      for (let i = 1; i < 199; i++) await table.add(key, 1, 200, ttl);
      const attempts = await Promise.all([a(OWNER), b(OWNER)]);
      expect(attempts.filter(Boolean)).toHaveLength(1);
      expect(await b(OWNER)).toBeNull();
      now += 86400000;
      expect(await b(OWNER)).not.toBeNull();
      await first!();
      expect(await table.add(key, 1, 200, ttl)).toBe(200);
      expect(CODEC.open((await table.get({ pk, sk: "trial" }))!)).toBe(
        new Date(start).toISOString(),
      );
    });

    it("keeps only activity metadata, expires it even before TTL cleanup", async () => {
      const table = await open();
      let now = Date.now();
      const history = createActivity(
        table,
        CODEC,
        KEYS.lookup,
        () => new Date(now),
      );
      const result = {
        tool: "read_scope",
        sources: ["github"],
        outcome: "ok" as const,
        count: 1,
        question: "private",
      };
      await history.record(OWNER, { id: "id", displayName: "app" }, result);
      expect(await history.list(OWNER)).toEqual([
        {
          time: new Date(now).toISOString(),
          connectionId: "id",
          appName: "app",
          tool: "read_scope",
          sources: ["github"],
          outcome: "ok",
          count: 1,
        },
      ]);
      now += 90 * 86400000;
      expect(await history.list(OWNER)).toEqual([]);
    });

    it("restores the whole table, then ends every pair, code and pending approval by raising the era", async () => {
      const source = await open();
      const snapshot = new Map<string, Item>();
      const table: StateTable = {
        ...source,
        async write(ops) {
          await source.write(ops);
          for (const op of ops) {
            const { pk, sk } = keyOf(op);
            const key = JSON.stringify([pk, sk]);
            if (op.op === "put") snapshot.set(key, op.item);
            if (op.op === "delete") snapshot.delete(key);
          }
        },
      };
      await setEra(table, 1);
      const a = openFrontDoor(table);
      const first = await signedIn(a),
        second = await signedIn(a);
      const rotated = await a.refresh(renewal(second.pair));
      const pending = await startSignIn(a);
      const approved = await approvedSignIn(a);
      const backup = [...snapshot.values()];
      await a.revoke(first.connectionId);
      await setEra(table, 2);
      const restored = await open();
      await restored.write(
        backup.map((item) => ({ op: "put", if: "absent", item })),
      );
      const b = openFrontDoor(restored);
      expect(await b.resolve(first.pair.accessToken)).not.toBeNull();
      await expect(
        openFrontDoor(restored, { minimumEra: 3 }).assertServable(),
      ).rejects.toThrow();
      await setEra(restored, 3);
      for (const pair of [first.pair, second.pair, rotated]) {
        expect(await b.resolve(pair.accessToken)).toBeNull();
        await expect(b.refresh(renewal(pair))).rejects.toThrow();
      }
      await expect(b.redeem(redemption(approved.code))).rejects.toThrow();
      await expect(
        b.approve(approval(pending.authorizationId)),
      ).rejects.toThrow();
      expect(await b.ownerConnections(OWNER)).toHaveLength(3);
    });
  });
}
