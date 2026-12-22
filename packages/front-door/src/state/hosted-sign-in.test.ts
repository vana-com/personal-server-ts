import {
  McpOAuthAuthorizationError,
  McpOAuthConflictError,
  type McpOAuthTokenOutput,
} from "@opendatalabs/personal-server-ts-core/mcp";
import { beforeEach, describe, expect, it } from "vitest";
import { openMemorySignIn, type HostedSignIn } from "./hosted-sign-in.js";
import { createMemoryStateTable } from "./memory-state-table.js";
import { UnreadableRecordError } from "./record-codec.js";
import { SignInUnavailableError } from "./sign-in-era.js";
import {
  approval,
  approvedSignIn,
  CLIENT,
  CODEC,
  GRANTS,
  KEYS,
  openFrontDoor,
  OTHER_OWNER,
  OWNER,
  redemption,
  renewal,
  setEra,
  signedIn,
  startSignIn,
} from "./sign-in.test-utils.js";
import type { Item, Key, StateTable } from "./state-table.js";

const SECOND = 1000;
const MINUTE = 60 * SECOND;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

let now: number;
let table: StateTable;
/** Two front doors on one table: refresh grace off, and 60 s. */
let door: HostedSignIn;
let graceful: HostedSignIn;

beforeEach(async () => {
  now = Date.parse("2026-01-01T00:00:00Z");
  const clock = { now: () => new Date(now) };
  table = createMemoryStateTable(clock);
  await setEra(table, 1);
  door = openFrontDoor(table, clock);
  graceful = openFrontDoor(table, { ...clock, refreshGraceSeconds: 60 });
});

const refused = (attempt: Promise<unknown>) =>
  expect(attempt).rejects.toMatchObject({
    constructor: McpOAuthAuthorizationError,
    code: "invalid_grant",
  });
const conflicts = (attempt: Promise<unknown>) =>
  expect(attempt).rejects.toBeInstanceOf(McpOAuthConflictError);
const connectionKey = (id: string): Key => ({ pk: `C#${id}`, sk: "conn" });
const signInKey = (id: string): Key => ({ pk: `A#${id}`, sk: "auth" });
/** What someone with write access to the table could do. */
const overwrite = (item: Item) =>
  table.write([{ op: "put", item, if: "always" }]);

describe("signing in", () => {
  it("keeps a used client for 90 days from issue or refresh, even before TTL cleanup", async () => {
    const clientId = "mcp-client-" + crypto.randomUUID();
    const record = { clientId, createdAt: new Date(now).toISOString() };
    const key = { pk: "N#" + clientId, sk: "client" };
    await door.clients.create(record);
    const pending = await startSignIn(door, clientId);
    const { authorizationCode } = await door.approve(
      approval(pending.authorizationId),
    );
    const pair = await door.redeem({
      ...redemption(authorizationCode),
      clientId,
    });
    const expectExpiry = async () => {
      expect((await table.get(key))?.ttl).toBe((now + 90 * DAY) / SECOND);
    };
    await expectExpiry();
    now += 6 * DAY;
    expect(await graceful.clients.getById(clientId)).toEqual(record);
    await graceful.refresh({ ...renewal(pair), clientId });
    await expectExpiry();
    now += 90 * DAY - 1;
    expect(await door.clients.getById(clientId)).toEqual(record);
    now++;
    expect(await door.clients.getById(clientId)).toBeNull();
  });

  it("goes from pending to a working pair, on any front door", async () => {
    const pending = await startSignIn(door);
    expect(await graceful.getAuthorization(pending.authorizationId)).toEqual(
      expect.objectContaining({ status: "pending", clientId: CLIENT }),
    );
    expect(
      (await graceful.getConnection(pending.connectionId))?.binding,
    ).toBeNull();
    expect(await door.ownerConnections(OWNER)).toEqual([]);

    const approved = await graceful.approve(approval(pending.authorizationId));
    const redirect = new URL(approved.redirectTo);
    expect(redirect.searchParams.get("code")).toBe(approved.authorizationCode);
    expect(redirect.searchParams.get("state")).toBe("client-state");
    const pair = await door.redeem(redemption(approved.authorizationCode));
    expect(pair).toMatchObject({ expiresIn: 3600, scope: "vana:read" });
    expect(await graceful.resolve(pair.accessToken)).toMatchObject({
      connection: {
        id: pending.connectionId,
        granteeAddress: pending.granteeAddress,
        status: "approved",
        grants: GRANTS,
      },
      binding: { owner: OWNER, chainId: 14800 },
    });
    const checksummed = OWNER.toUpperCase().replace("0X", "0x");
    const owned = await door.ownerConnections(checksummed as `0x${string}`);
    expect(owned.map(({ id }) => id)).toEqual([pending.connectionId]);
    expect(await door.ownerConnections(OTHER_OWNER)).toEqual([]);
  });

  it("leaves other pending sign-ins of the same client alone", async () => {
    const first = await startSignIn(door);
    now += 9 * MINUTE;
    const second = await startSignIn(door);
    for (const { authorizationId } of [first, second])
      await door.approve(approval(authorizationId));
  });

  it("approves once, for one owner", async () => {
    const { authorizationId, connectionId } = await startSignIn(door);
    await door.approve(approval(authorizationId));
    await conflicts(graceful.approve(approval(authorizationId, OTHER_OWNER)));
    expect((await door.getConnection(connectionId))?.binding?.owner).toBe(
      OWNER,
    );
    expect(await door.ownerConnections(OTHER_OWNER)).toEqual([]);
  });

  it("redeems a code once, and only for the client, address and proof it was made for", async () => {
    const { code, authorizationId, connectionId } = await approvedSignIn(door);
    const good = redemption(code);
    for (const bad of [
      { clientId: "other" },
      { redirectUri: "https://claude.ai/other" },
      { codeVerifier: "w".repeat(48) },
      { codeVerifier: "" },
      { authorizationCode: "" },
      { authorizationCode: authorizationId },
      { authorizationCode: code.replace(authorizationId, connectionId) },
    ])
      await refused(door.redeem({ ...good, ...bad }));

    const pair = await door.redeem(good);
    await refused(door.redeem(good));
    await refused(graceful.redeem(good));
    // The replay gave nothing and took nothing.
    expect(await door.resolve(pair.accessToken)).not.toBeNull();
    await door.refresh(renewal(pair));
  });

  it("does not redeem before approval", async () => {
    const pending = await startSignIn(door);
    const { code } = await approvedSignIn(door);
    await refused(
      door.redeem(
        redemption(code.replace(/\w{8}-.*?\./, `${pending.authorizationId}.`)),
      ),
    );
  });

  it("keeps a client's name for the approval page", async () => {
    const clientId = `mcp-client-${crypto.randomUUID()}`;
    const record = { clientId, clientName: "Claude", createdAt: "2026-01-01" };
    await door.clients.create(record);
    expect(await graceful.clients.getById(clientId)).toEqual(record);
    expect(await door.clients.getById("x".repeat(5000))).toBeNull();
  });
});

describe("refreshing with grace off", () => {
  it("replaces the pair and ends the old one at once", async () => {
    const { pair } = await signedIn(door);
    now += 10 * MINUTE;
    const next = await door.refresh(renewal(pair));
    expect(next.expiresIn).toBe(3600);
    expect(next.accessToken).not.toBe(pair.accessToken);
    expect(await door.resolve(pair.accessToken)).toBeNull();
    expect(await door.resolve(next.accessToken)).not.toBeNull();
  });

  it("cancels the chain when an old refresh token comes back", async () => {
    const { pair } = await signedIn(door);
    const next = await door.refresh(renewal(pair));
    await refused(door.refresh(renewal(pair)));
    await refused(door.refresh(renewal(next)));
    await refused(graceful.refresh(renewal(next)));
    // The current access token runs out by itself.
    expect(await door.resolve(next.accessToken)).not.toBeNull();
    now += HOUR;
    expect(await door.resolve(next.accessToken)).toBeNull();
  });

  it("stays off when another front door's clock runs ahead", async () => {
    const { pair } = await signedIn(door);
    now += 5 * SECOND;
    const next = await door.refresh(renewal(pair));
    now -= 5 * SECOND;
    expect(await door.resolve(pair.accessToken)).toBeNull();
    await refused(door.refresh(renewal(pair)));
    await refused(door.refresh(renewal(next)));
  });

  it("refuses another client's refresh token without harming its owner", async () => {
    const { pair } = await signedIn(door);
    await refused(
      door.refresh({ refreshToken: pair.refreshToken, clientId: "other" }),
    );
    await refused(door.refresh({ refreshToken: "", clientId: CLIENT }));
    await refused(
      door.refresh({ refreshToken: pair.accessToken, clientId: CLIENT }),
    );
    expect(await door.resolve(pair.refreshToken)).toBeNull();
    await door.refresh(renewal(pair));
  });
});

describe("refreshing with 60 s of grace", () => {
  it("repeats the same pair for a lost reply, with the time it has left", async () => {
    const { pair } = await signedIn(graceful);
    const next = await graceful.refresh(renewal(pair));
    now += 59 * SECOND;
    const again = await graceful.refresh(renewal(pair));
    expect(again).toEqual({ ...next, expiresIn: 3600 - 59 });
    expect(await graceful.resolve(pair.accessToken)).not.toBeNull();
    // The repeats extended nothing.
    now += 1 * SECOND;
    expect(await graceful.resolve(pair.accessToken)).toBeNull();
    await refused(graceful.refresh(renewal(pair)));
    await refused(graceful.refresh(renewal(next)));
  });

  it("covers only the pair before the current one", async () => {
    const { pair } = await signedIn(graceful);
    const second = await graceful.refresh(renewal(pair));
    const third = await graceful.refresh(renewal(second));
    expect(await graceful.resolve(pair.accessToken)).toBeNull();
    expect(await graceful.resolve(second.accessToken)).not.toBeNull();
    await refused(graceful.refresh(renewal(pair)));
    // The chain is cancelled, so nothing of the grace remains.
    await refused(graceful.refresh(renewal(second)));
    await refused(graceful.refresh(renewal(third)));
    expect(await graceful.resolve(second.accessToken)).toBeNull();
    expect(await graceful.resolve(third.accessToken)).not.toBeNull();
  });

  it("still checks the client", async () => {
    const { pair } = await signedIn(graceful);
    const next = await graceful.refresh(renewal(pair));
    await refused(
      graceful.refresh({ refreshToken: pair.refreshToken, clientId: "other" }),
    );
    await graceful.refresh(renewal(next));
  });

  it("does not let the previous access token outlive its own hour", async () => {
    const { pair } = await signedIn(graceful);
    now += HOUR - 10 * SECOND;
    await graceful.refresh(renewal(pair));
    now += 9 * SECOND;
    expect(await graceful.resolve(pair.accessToken)).not.toBeNull();
    now += 1 * SECOND;
    expect(await graceful.resolve(pair.accessToken)).toBeNull();
  });

  it("is at most 60 s", () => {
    for (const refreshGraceSeconds of [-1, 61, NaN, Infinity])
      expect(() => openFrontDoor(table, { refreshGraceSeconds })).toThrow();
  });
});

describe("an old refresh token that proves nothing", () => {
  it("changes nothing for another client", async () => {
    for (const each of [door, graceful]) {
      const { pair, connectionId } = await signedIn(each);
      const second = await each.refresh(renewal(pair));
      const third = await each.refresh(renewal(second));
      const before = await table.get(connectionKey(connectionId));
      for (const { refreshToken } of [pair, second, third])
        await refused(each.refresh({ refreshToken, clientId: "other" }));
      expect(await table.get(connectionKey(connectionId))).toEqual(before);
      await each.refresh(renewal(third));
    }
  });

  it("changes nothing once it has expired, even while the chain goes on", async () => {
    for (const each of [door, graceful]) {
      const { pair, connectionId } = await signedIn(each);
      now += 7 * DAY - 30 * SECOND;
      const next = await each.refresh(renewal(pair));
      const before = await table.get(connectionKey(connectionId));
      now += 30 * SECOND;
      await refused(each.refresh(renewal(pair)));
      expect(await table.get(connectionKey(connectionId))).toEqual(before);

      const last = await each.refresh(renewal(next));
      const ended = await table.get(connectionKey(connectionId));
      now += 7 * DAY;
      for (const old of [pair, next, last])
        await refused(each.refresh(renewal(old)));
      expect(await table.get(connectionKey(connectionId))).toEqual(ended);
    }
  });
});

describe("a write that happened but whose reply was lost", () => {
  /** The next change through the returned front door commits, then fails. */
  const losing = (refreshGraceSeconds = 0) => {
    let lose = true;
    const flaky: StateTable = {
      ...table,
      write: async (ops) => {
        await table.write(ops);
        if (!lose) return;
        lose = false;
        throw new Error("timed out");
      },
    };
    return openFrontDoor(flaky, {
      refreshGraceSeconds,
      now: () => new Date(now),
    });
  };
  const timesOut = (attempt: Promise<unknown>) =>
    expect(attempt).rejects.toThrow("timed out");

  it("approve: the sign-in must start over", async () => {
    const { authorizationId, connectionId } = await startSignIn(door);
    const lossy = losing();
    await timesOut(lossy.approve(approval(authorizationId)));
    await conflicts(lossy.approve(approval(authorizationId)));
    // The owner sees the unused connection and can remove it.
    const [unused] = await door.ownerConnections(OWNER);
    expect(unused).toMatchObject({ id: connectionId, status: "approved" });
    await door.revoke(connectionId);
  });

  it("redeem: the client must sign in again", async () => {
    const { code } = await approvedSignIn(door);
    const lossy = losing();
    await timesOut(lossy.redeem(redemption(code)));
    await refused(lossy.redeem(redemption(code)));
  });

  it("refresh, grace off: repeating it ends the chain", async () => {
    const { pair, connectionId } = await signedIn(door);
    const lossy = losing();
    await timesOut(lossy.refresh(renewal(pair)));
    expect(await door.resolve(pair.accessToken)).toBeNull();
    await refused(lossy.refresh(renewal(pair)));
    await refused(lossy.refresh(renewal(pair)));
    // Only the tokens are gone, not the connection.
    expect((await door.getConnection(connectionId))?.connection.status).toBe(
      "approved",
    );
  });

  it("refresh, with grace: repeating it gives the lost pair", async () => {
    const { pair } = await signedIn(graceful);
    const lossy = losing(60);
    await timesOut(lossy.refresh(renewal(pair)));
    const next = await lossy.refresh(renewal(pair));
    expect(await door.resolve(next.accessToken)).not.toBeNull();
    await lossy.refresh(renewal(next));
  });

  it("widen: repeating it is safe", async () => {
    const { connectionId } = await signedIn(door);
    const grants = [...GRANTS, { grantId: "0xdef", scopes: ["x.y"] }];
    const lossy = losing();
    await timesOut(lossy.widen({ connectionId, grants }));
    expect((await lossy.widen({ connectionId, grants })).grants).toEqual(
      grants,
    );
  });

  it("revoke: it has taken effect, and repeating it is safe", async () => {
    const { pair, connectionId } = await signedIn(door);
    const lossy = losing();
    await timesOut(lossy.revoke(connectionId));
    expect(await door.resolve(pair.accessToken)).toBeNull();
    expect((await lossy.revoke(connectionId)).status).toBe("revoked");
  });
});

describe("expiry", () => {
  it("ends a pending sign-in and an unused code after ten minutes", async () => {
    const pending = await startSignIn(door);
    const approved = await approvedSignIn(door);
    now += 10 * MINUTE;
    expect(await door.getAuthorization(pending.authorizationId)).toBeNull();
    await conflicts(door.approve(approval(pending.authorizationId)));
    await refused(door.redeem(redemption(approved.code)));
  });

  it("ends an access token after an hour and a refresh token after a week", async () => {
    for (const each of [door, graceful]) {
      const { pair } = await signedIn(each);
      now += HOUR - 1;
      expect(await each.resolve(pair.accessToken)).not.toBeNull();
      now += 1;
      expect(await each.resolve(pair.accessToken)).toBeNull();
      const next = await each.refresh(renewal(pair));
      now += 7 * DAY;
      await refused(each.refresh(renewal(next)));
      expect(await each.resolve(next.accessToken)).toBeNull();
    }
  });

  it("does not depend on the table deleting anything", async () => {
    const { authorizationId } = await startSignIn(door);
    const item = (await table.get(signInKey(authorizationId)))!;
    expect(item.ttl! * SECOND).toBe(now + 70 * MINUTE);
    now += 10 * MINUTE;
    await overwrite({ ...item, ttl: undefined });
    await conflicts(door.approve(approval(authorizationId)));
  });
});

describe("revoking", () => {
  const expectDead = async (
    each: HostedSignIn,
    connectionId: string,
    pairs: McpOAuthTokenOutput[],
  ) => {
    for (const pair of pairs) {
      expect(await each.resolve(pair.accessToken)).toBeNull();
      await refused(each.refresh(renewal(pair)));
    }
    const grants = [...GRANTS, { grantId: "0xdef", scopes: ["x.y"] }];
    await conflicts(each.widen({ connectionId, grants }));
    await conflicts(each.requestAccess({ connectionId, scopes: ["x.y"] }));
    const again = await each.revoke(connectionId);
    expect(again.status).toBe("revoked");
    expect((await each.getConnection(connectionId))?.connection).toEqual(again);
  };

  it("is final for every token of the connection, grace included", async () => {
    const { pair, connectionId } = await signedIn(graceful);
    const next = await graceful.refresh(renewal(pair));
    await door.revoke(connectionId);
    for (const each of [graceful, door])
      await expectDead(each, connectionId, [pair, next]);
    expect((await door.ownerConnections(OWNER))[0]?.status).toBe("revoked");
  });

  it("is final for an approved sign-in whose code was not used yet", async () => {
    const { code, connectionId, authorizationId } = await approvedSignIn(door);
    await door.revoke(connectionId);
    await refused(door.redeem(redemption(code)));
    await conflicts(door.approve(approval(authorizationId)));
    await expectDead(door, connectionId, []);
  });

  it("is final for a pending sign-in", async () => {
    const { authorizationId, connectionId } = await startSignIn(door);
    await door.revoke(connectionId);
    await conflicts(door.approve(approval(authorizationId)));
    await expectDead(door, connectionId, []);
  });

  it("forgets the connection and its link 30 days later", async () => {
    const { connectionId } = await signedIn(door);
    expect((await table.get(connectionKey(connectionId)))?.ttl).toBeUndefined();
    await door.revoke(connectionId);
    now += 30 * DAY;
    await startSignIn(door);
    expect(await door.ownerConnections(OWNER)).toEqual([]);
    expect(await door.getConnection(connectionId)).toBeNull();
  });
});

describe("widening and asking for access", () => {
  const more = { grantId: "0xdef", scopes: ["github.profile"] };

  it("rejects stale grant checks inside both transactions", async () => {
    const { connectionId } = await signedIn(door);
    const checked = {
      revision:
        (await door.getConnection(connectionId))!.connection.revision ?? 0,
      live: GRANTS,
    };
    await door.widen({ connectionId, grants: [...GRANTS, more] });
    await conflicts(door.revoke(connectionId, checked.revision));
    await conflicts(
      door.requestAccess({ connectionId, scopes: more.scopes, checked }),
    );
    await conflicts(door.widen({ connectionId, grants: GRANTS, checked }));
    expect((await door.getConnection(connectionId))!.connection.grants).toEqual(
      [...GRANTS, more],
    );
  });

  it("keeps the sign-in and never drops access given meanwhile", async () => {
    const { pair, connectionId } = await signedIn(door);
    await door.requestAccess({ connectionId, scopes: more.scopes });
    const asked = await door.getConnection(connectionId);
    expect(asked?.connection.scopeAccessRequest?.scopes).toEqual(more.scopes);
    expect(asked?.connection.grants).toEqual(GRANTS);

    const grants = [...GRANTS, more];
    const widened = await graceful.widen({ connectionId, grants });
    expect(widened.grants).toEqual(grants);
    expect(widened.scopeAccessRequest).toBeUndefined();
    const other = { grantId: "0x123", scopes: ["x.y"] };
    await conflicts(door.widen({ connectionId, grants: [...GRANTS, other] }));
    expect((await door.resolve(pair.accessToken))?.connection.grants).toEqual(
      grants,
    );
  });

  it("lets an approval answer the request the owner saw, and an old denial", async () => {
    const { connectionId } = await signedIn(door);
    const seen = ["github.profile", "x.y"];
    await door.requestAccess({ connectionId, scopes: seen });
    await door.denyAccess(connectionId);
    await door.requestAccess({ connectionId, scopes: seen });
    // Asked for after the owner opened the page.
    const { connection } = await door.requestAccess({
      connectionId,
      scopes: ["later.scope"],
    });
    const input = {
      connectionId,
      grants: [...GRANTS, more],
      reviewedScopes: seen,
    };
    await conflicts(door.widen(input));
    const { requestedAt } = connection.scopeAccessRequest!;
    const answer = { ...input, approval: { requestedAt } };
    const widened = await door.widen(answer);
    expect(widened.scopeAccessRequest?.scopes).toEqual(["later.scope"]);
    expect(widened.scopeAccessDecision).toMatchObject({
      decision: "approved",
      approvedScopes: ["github.profile"],
      deniedScopes: ["x.y"],
    });
    // The page lost the answer and sends the approval again, after another
    // request for something it left out.
    await door.requestAccess({ connectionId, scopes: ["x.y"] });
    const before = (await door.getConnection(connectionId))!.connection;
    now += MINUTE;
    expect(await door.widen(answer)).toEqual(before);
    expect((await door.getConnection(connectionId))!.connection).toEqual(
      before,
    );
  });

  it("clears an old denial when the scope is granted without a request", async () => {
    const { connectionId } = await signedIn(door);
    const grants = [...GRANTS, more];
    await door.requestAccess({
      connectionId,
      scopes: [...more.scopes, "x.y"],
    });
    const { scopeAccessDecision } = await door.denyAccess(connectionId);
    const approval = { decidedAt: scopeAccessDecision!.decidedAt };
    const partly = await door.widen({ connectionId, grants, approval });
    expect(partly.scopeAccessDecision?.deniedScopes).toEqual(["x.y"]);
    const wider = { grantId: "0x123", scopes: ["x.y"] };
    const all = await door.widen({
      connectionId,
      grants: [...grants, wider],
      approval,
    });
    expect(all.scopeAccessDecision).toBeUndefined();
  });

  it("leaves the rest of a request open for a page that names no reviewed scopes", async () => {
    const { connectionId } = await signedIn(door);
    await door.requestAccess({ connectionId, scopes: [...more.scopes, "x.y"] });
    const grants = [...GRANTS, more];
    const widened = await door.widen({ connectionId, grants });
    expect(widened.scopeAccessRequest?.scopes).toEqual(["x.y"]);
  });

  it("keeps the time of a request that is repeated unchanged", async () => {
    const { connectionId } = await signedIn(door);
    const ask = async (scopes: string[], reason?: string) => {
      const { connection } = await door.requestAccess({
        connectionId,
        scopes,
        reason,
      });
      return connection.scopeAccessRequest!;
    };
    const first = await ask(["x.y"], "To plan a trip.");
    now += MINUTE;
    // Said in other words, it is still what the owner has on the page.
    for (const reason of [undefined, "For the trip."])
      expect(await ask(["x.y"], reason)).toMatchObject({
        reason: "To plan a trip.",
        requestedAt: first.requestedAt,
      });
    expect((await ask(["x.z"])).requestedAt).not.toBe(first.requestedAt);
    await door.denyAccess(connectionId);
    const again = await ask(["x.y", "x.z"], "For the trip.");
    expect(again.reason).toBe("For the trip.");
    expect(again.requestedAt).not.toBe(first.requestedAt);
  });

  it("does nothing for a connection that is only pending", async () => {
    const { connectionId } = await startSignIn(door);
    await conflicts(door.widen({ connectionId, grants: GRANTS }));
    await conflicts(door.requestAccess({ connectionId, scopes: ["x.y"] }));
    await conflicts(door.denyAccess(connectionId));
  });

  it("records a declined request once and leaves the grants alone", async () => {
    const { connectionId } = await signedIn(door);
    await door.requestAccess({ connectionId, scopes: more.scopes });
    await door.denyAccess(connectionId);
    const { connection } = (await door.getConnection(connectionId))!;
    expect(connection.scopeAccessRequest).toBeUndefined();
    expect(connection.scopeAccessDecision?.deniedScopes).toEqual(more.scopes);
    expect(connection.grants).toEqual(GRANTS);
    await expect(door.denyAccess(connectionId)).rejects.toMatchObject({
      code: "NO_PENDING_REQUEST",
    });
  });
});

describe("a table that was tampered with or restored", () => {
  it("refuses a record moved to another key or given another revision", async () => {
    const mine = await signedIn(door);
    const theirs = await signedIn(door);
    const item = (await table.get(connectionKey(mine.connectionId)))!;
    const resolve = () => door.resolve(theirs.pair.accessToken);
    await overwrite({ ...item, ...connectionKey(theirs.connectionId) });
    await expect(resolve()).rejects.toBeInstanceOf(UnreadableRecordError);
    await overwrite({ ...item, rev: item.rev + 1 });
    for (const attempt of [
      door.resolve(mine.pair.accessToken),
      door.refresh(renewal(mine.pair)),
      door.revoke(mine.connectionId),
    ])
      await expect(attempt).rejects.toBeInstanceOf(UnreadableRecordError);
  });

  it("does not notice a whole old record put back; only a new era stops it", async () => {
    const { pair, connectionId } = await signedIn(door);
    const before = (await table.get(connectionKey(connectionId)))!;
    await door.revoke(connectionId);
    await overwrite(before);
    // The known gap: the revoked connection works again.
    expect(await door.resolve(pair.accessToken)).not.toBeNull();

    await setEra(table, 2);
    expect(await door.resolve(pair.accessToken)).toBeNull();
    await refused(door.refresh(renewal(pair)));
  });

  it("refuses a token newer than the record, when it was put back after a refresh", async () => {
    const { pair, connectionId } = await signedIn(door);
    const before = (await table.get(connectionKey(connectionId)))!;
    const next = await door.refresh(renewal(pair));
    await overwrite(before);
    expect(await door.resolve(next.accessToken)).toBeNull();
    await refused(door.refresh(renewal(next)));
  });

  it("ends codes and pending approvals with the era too", async () => {
    const pending = await startSignIn(door);
    const approved = await approvedSignIn(door);
    await setEra(table, 2);
    expect(await door.getAuthorization(pending.authorizationId)).toBeNull();
    await conflicts(door.approve(approval(pending.authorizationId)));
    await refused(door.redeem(redemption(approved.code)));
    expect((await signedIn(door)).pair.expiresIn).toBe(3600);
  });

  it("serves nothing below the image's era, or without an era", async () => {
    const { pair, code, connectionId, authorizationId } = await signedIn(door);
    const newImage = openFrontDoor(table, { minimumEra: 2 });
    const empty = openFrontDoor(createMemoryStateTable());
    const clientId = `mcp-client-${crypto.randomUUID()}`;
    for (const each of [newImage, empty])
      for (const attempt of [
        () => each.assertServable(),
        () => startSignIn(each),
        () => each.approve(approval(authorizationId)),
        () => each.redeem(redemption(code)),
        () => each.refresh(renewal(pair)),
        () => each.resolve(pair.accessToken),
        () => each.revoke(connectionId),
        () => each.widen({ connectionId, grants: GRANTS }),
        () => each.requestAccess({ connectionId, scopes: ["x.y"] }),
        () => each.getAuthorization(authorizationId),
        () => each.getConnection(connectionId),
        () => each.ownerConnections(OWNER),
        () => each.clients.create({ clientId, createdAt: "2026-01-01" }),
        () => each.clients.getById(clientId),
      ])
        await expect(attempt()).rejects.toBeInstanceOf(SignInUnavailableError);
    await setEra(table, 2);
    await newImage.assertServable();
  });

  it("never lowers the era", async () => {
    await setEra(table, 5);
    for (const era of [4, 5, 0, 5.5])
      await expect(setEra(table, era)).rejects.toThrow();
    await openFrontDoor(table, { minimumEra: 5 }).assertServable();
  });
});

describe("what the table sees", () => {
  it("is ciphertext at keys that do not name the owner", async () => {
    const items: Item[] = [];
    const watched: StateTable = {
      ...table,
      write: (ops) => {
        items.push(...ops.flatMap((op) => (op.op === "put" ? [op.item] : [])));
        return table.write(ops);
      },
    };
    const each = openFrontDoor(watched, { now: () => new Date(now) });
    const { pair, code } = await signedIn(each);
    const next = await each.refresh(renewal(pair));
    const plain = items.map((item) => ({
      key: `${item.pk}/${item.sk}`,
      body: JSON.stringify(CODEC.open(item)),
    }));
    expect(plain).toHaveLength(8);
    // The tokens are not even inside the encrypted bodies.
    for (const { key, body } of plain) {
      expect(key).not.toContain(OWNER.slice(2));
      for (const credential of [
        code,
        ...[pair, next].flatMap((p) => [p.accessToken, p.refreshToken]),
      ])
        expect(body).not.toContain(credential.split(".").at(-1));
    }
    for (const { body } of items)
      expect(Buffer.from(body).toString("latin1")).not.toMatch(
        /claude|spotify|0x1111/i,
      );
  });
});

it("opens on its own in memory", async () => {
  const alone = await openMemorySignIn({ keys: KEYS, minimumEra: 3 });
  const { pair } = await signedIn(alone);
  expect(await alone.resolve(pair.accessToken)).not.toBeNull();
  // A restart forgets it; the client signs in again.
  const restarted = await openMemorySignIn({ keys: KEYS, minimumEra: 3 });
  expect(await restarted.resolve(pair.accessToken)).toBeNull();
  await refused(restarted.refresh(renewal(pair)));
});

it("leaves room for revocation when a widening would fill the item", async () => {
  const { connectionId } = await signedIn(door);
  const grants = [
    ...GRANTS,
    { grantId: "0xff", scopes: Array(25000).fill("github.profile") },
  ];
  await expect(door.widen({ connectionId, grants })).rejects.toThrow(
    "too large",
  );
  expect((await door.revoke(connectionId)).status).toBe("revoked");
});
