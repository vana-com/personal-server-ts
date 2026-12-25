import Database from "better-sqlite3";
import { afterEach, describe, expect, it } from "vitest";
import { createRecordQuery, type RecordQuery } from "../localdb/index.js";
import type { PdppTokenContext } from "../ports/pdpp-auth.js";
import type { StreamDeclarationRegistry } from "../storage/pdpp-records/stream-declaration.js";
import { PdppError } from "../errors/pdpp-catalog.js";
import { PDPP_VERSION } from "../pdpp-version.js";
import { createCursorSeal } from "./pdpp-cursor-seal.js";
import {
  listPdppRecords,
  type PdppRecordListPorts,
} from "./pdpp-records-list.js";

const owner: PdppTokenContext = {
  active: true,
  tokenKind: "owner",
  subjectId: "owner",
};

const declaration = { name: "posts" } as never;
const declarations: StreamDeclarationRegistry = {
  get: () => declaration,
  forInstance: () => declaration,
  declares: () => true,
  list: () => [declaration],
};

const open: Database.Database[] = [];
afterEach(() => {
  for (const db of open.splice(0)) db.close();
});

/** A real `records` table, so the count runs as SQL over the page's own filter. */
function seeded(
  rows: Record<string, number>,
  other: Record<string, number>,
  /** Runs after each statement has read, before its caller resumes. */
  afterStatement?: (sql: string, db: Database.Database) => void,
) {
  const db = new Database(":memory:");
  open.push(db);
  db.exec(`CREATE TABLE records (
    connection_id TEXT NOT NULL, stream TEXT NOT NULL, pk_hash TEXT NOT NULL,
    record_key TEXT NOT NULL, stamp_o INTEGER NOT NULL, stamp_r TEXT NOT NULL,
    body TEXT NOT NULL, body_sha256 TEXT NOT NULL, first_o INTEGER, seen_o INTEGER, seen_r TEXT,
    PRIMARY KEY (connection_id, stream, pk_hash)) WITHOUT ROWID;`);
  const insert = db.prepare(
    "INSERT INTO records VALUES (?, ?, ?, ?, 1, 'r', '{}', 'h', NULL, NULL, NULL)",
  );
  const add = (stream: string, counts: Record<string, number>) => {
    for (const [connection, count] of Object.entries(counts))
      for (let i = 0; i < count; i++) {
        const key = `${connection}-${String(i).padStart(3, "0")}`;
        insert.run(connection, stream, `pk-${key}`, key);
      }
  };
  add("posts", rows);
  add("comments", other);
  return createRecordQuery({
    query: async (sql, params = []) => {
      const result = db.prepare(sql).all(...params) as never;
      afterStatement?.(sql, db);
      return result;
    },
  });
}

function ports(
  recordQuery: RecordQuery,
  instances: string[],
): PdppRecordListPorts {
  return {
    accountMode: { read: () => "switched" },
    recordQuery,
    declarations,
    ownerInstances: () => instances,
  };
}

async function list(
  p: PdppRecordListPorts,
  query: string,
  prefer: string | undefined,
  context = owner,
) {
  const { body } = await listPdppRecords(p, {
    url: `https://ps.test/v1/streams/posts/records?${query}`,
    stream: "posts",
    context,
    prefer,
  });
  return body as {
    data: unknown[];
    has_more: boolean;
    next_cursor?: string;
    meta?: Record<string, unknown>;
  };
}

describe("local record list count", () => {
  it("states the stream's full total on every page when exact is preferred", async () => {
    const query = seeded({ a: 7, b: 5 }, { a: 4 });
    const p = ports(query, ["a", "b"]);
    const seen: Array<unknown> = [];
    let cursor: string | undefined;
    let rows = 0;
    do {
      const page = await list(
        p,
        `limit=5${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`,
        "count=exact",
      );
      seen.push(page.meta?.count);
      rows += page.data.length;
      cursor = page.next_cursor;
    } while (cursor);
    expect(rows).toBe(12);
    expect(seen).toHaveLength(3);
    expect(seen).toEqual(Array(3).fill({ kind: "exact", value: 12 }));
  });

  it("states a total of zero for an empty stream", async () => {
    const page = await list(ports(seeded({}, {}), ["a"]), "", "count=exact");
    expect(page.meta?.count).toEqual({ kind: "exact", value: 0 });
  });

  it("reads count among other Prefer tokens, and states none unasked", async () => {
    const p = ports(seeded({ a: 3 }, {}), ["a"]);
    expect(
      (await list(p, "", "return=minimal, count=exact")).meta?.count,
    ).toEqual({ kind: "exact", value: 3 });
    for (const prefer of [undefined, "", "count=none", "return=minimal"]) {
      expect((await list(p, "", prefer)).meta).toBeUndefined();
    }
  });

  it("counts the rows its page lists when a row is admitted mid-read", async () => {
    let admitted = false;
    const query = seeded({ a: 1 }, {}, (sql, db) => {
      // The first read that counts has finished; a writer lands before the
      // caller can issue its next read.
      if (admitted || !/count\(\*\)/i.test(sql)) return;
      admitted = true;
      db.prepare(
        "INSERT INTO records VALUES ('a', 'posts', 'pk-late', 'a-late', 1, 'r', '{}', 'h', NULL, NULL, NULL)",
      ).run();
    });
    const page = await list(ports(query, ["a"]), "limit=100", "count=exact");
    expect(admitted).toBe(true);
    expect(page.meta?.count).toEqual({
      kind: "exact",
      value: page.data.length,
    });
  });

  it("downgrades with a warning where it cannot count the whole stream", async () => {
    const query = {
      ...seeded({ a: 3 }, {}),
      changesSince: async () => ({ changes: [], nextCursor: null }),
    };
    // A change session reads the frozen history port.
    const page = await list(
      {
        ...ports(query, ["a"]),
        recordHistory: async () => ({ data: [], hasMore: false }),
      },
      "changes_since=beginning",
      "count=exact",
    );
    expect(page.meta?.count).toBeUndefined();
    expect(page.meta?.warnings).toEqual([
      expect.objectContaining({ code: "count_downgraded", param: "count" }),
    ]);
  });
});

describe("owner sync token after a whole-store restore (RS-20b)", () => {
  // One seal for mint and replay, as a persisted key survives the restore:
  // the kit copies/restores the whole data directory, sidecar included.
  const seal = createCursorSeal(new Uint8Array(32).fill(7));
  let historyCalls = 0;
  const history = async (
    _stream: string,
    options: { changesSince?: string },
  ) => {
    historyCalls++;
    if (options.changesSince === undefined)
      return { data: [], hasMore: false, nextChangesSince: "inner-horizon" };
    // The inner signature refuses a horizon/target set the restored store
    // never held (localdb/query.ts) with 410, once the seal lets it through.
    throw new PdppError("cursor_expired", "changes_since cursor has expired");
  };
  const rsPorts = (instances: string[]): PdppRecordListPorts => ({
    accountMode: { read: () => "switched" },
    recordQuery: {} as RecordQuery,
    recordHistory: history as never,
    declarations,
    ownerInstances: () => instances,
    cursorSeal: seal,
  });
  const sync = (p: PdppRecordListPorts, query: string, context = owner) =>
    listPdppRecords(p, {
      url: `https://ps.test/v1/streams/posts/records?${query}`,
      stream: "posts",
      context,
    });
  async function minted(): Promise<string> {
    const { body } = await sync(rsPorts(["a", "b"]), "changes_since=beginning");
    const token = body.next_changes_since;
    if (typeof token !== "string") throw new Error("no sync token minted");
    return token;
  }

  it("gives 410, not 400, when the instance set differs after restore", async () => {
    const token = await minted();
    const before = historyCalls;
    await expect(
      sync(rsPorts(["a"]), `changes_since=${encodeURIComponent(token)}`),
    ).rejects.toMatchObject({ code: "cursor_expired", status: 410 });
    // The set check answers before the store is asked.
    expect(historyCalls).toBe(before);
  });

  it("gives 410 for a page cursor of a sync from the beginning after the set changes", async () => {
    // No sync token rides along, so only the page cursor's own set can refuse,
    // and the store would serve the page if asked.
    let calls = 0;
    const servingHistory = async () => {
      calls++;
      return { data: [], hasMore: true, nextCursor: "inner-page" };
    };
    const servingPorts = (instances: string[]): PdppRecordListPorts => ({
      ...rsPorts(instances),
      recordHistory: servingHistory as never,
    });
    const q = "changes_since=beginning";
    const { body } = await sync(servingPorts(["a", "b"]), q);
    const cursor = body.next_cursor;
    if (typeof cursor !== "string") throw new Error("no page cursor minted");
    const before = calls;
    await expect(
      sync(servingPorts(["a"]), `${q}&cursor=${encodeURIComponent(cursor)}`),
    ).rejects.toMatchObject({ code: "cursor_expired", status: 410 });
    expect(calls).toBe(before);
    await expect(
      sync(
        servingPorts(["b", "a"]),
        `${q}&cursor=${encodeURIComponent(cursor)}`,
      ),
    ).resolves.toBeTruthy();
  });

  it("gives 410, not 400, for a sync token and its page cursor after restore", async () => {
    const token = await minted();
    // Before the restore the session's first page hands out a page cursor;
    // after it, the inner history refuses the old horizon with 410.
    let restored = false;
    const sessionHistory = async () => {
      if (restored)
        throw new PdppError(
          "cursor_expired",
          "changes_since cursor has expired",
        );
      return { data: [], hasMore: true, nextCursor: "inner-page" };
    };
    const sessionPorts = (instances: string[]): PdppRecordListPorts => ({
      ...rsPorts(instances),
      recordHistory: sessionHistory as never,
    });
    const q = `changes_since=${encodeURIComponent(token)}`;
    const { body } = await sync(sessionPorts(["a", "b"]), q);
    const cursor = body.next_cursor;
    if (typeof cursor !== "string") throw new Error("no page cursor minted");
    restored = true;
    await expect(
      sync(sessionPorts(["a"]), `${q}&cursor=${encodeURIComponent(cursor)}`),
    ).rejects.toMatchObject({ code: "cursor_expired", status: 410 });
  });

  it("still gives 400 for a forged token", async () => {
    const token = await minted();
    const forged = token.slice(0, -2) + (token.endsWith("AA") ? "BB" : "AA");
    const before = historyCalls;
    await expect(
      sync(rsPorts(["a"]), `changes_since=${encodeURIComponent(forged)}`),
    ).rejects.toMatchObject({ code: "invalid_cursor", status: 400 });
    expect(historyCalls).toBe(before);
  });

  it("goes on from a sync link that the version before this one issued", async () => {
    // That version sealed the instance set into the binding, not the token.
    const issued = (instances: string[]) =>
      seal.seal(
        "sync",
        [
          PDPP_VERSION,
          ["owner", owner.subjectId ?? null, owner.sourceId ?? null, instances],
          "posts",
          null,
          null,
          "desc",
          null,
        ],
        "earlier-horizon",
      );
    const seen: (string | undefined)[] = [];
    const readsOn = (instances: string[]): PdppRecordListPorts => ({
      ...rsPorts(instances),
      recordHistory: (async (
        _stream: string,
        options: { changesSince?: string },
      ) => {
        seen.push(options.changesSince);
        return { data: [], hasMore: false, nextChangesSince: "next-horizon" };
      }) as never,
    });
    const token = await issued(["a", "b"]);
    await sync(
      readsOn(["b", "a"]),
      `changes_since=${encodeURIComponent(token)}`,
    );
    expect(seen).toEqual(["earlier-horizon"]);
    await expect(
      sync(readsOn(["a"]), `changes_since=${encodeURIComponent(token)}`),
    ).rejects.toMatchObject({ code: "invalid_cursor", status: 400 });
    expect(seen).toHaveLength(1);
  });

  it("still gives 400 under a different subject or query", async () => {
    const token = await minted();
    const q = `changes_since=${encodeURIComponent(token)}`;
    await expect(
      sync(rsPorts(["a"]), q, { ...owner, subjectId: "someone-else" }),
    ).rejects.toMatchObject({ code: "invalid_cursor", status: 400 });
    await expect(
      sync(rsPorts(["a", "b"]), `${q}&order=asc`),
    ).rejects.toMatchObject({ code: "invalid_cursor", status: 400 });
  });
});

describe("owner page cursor across a changed instance set", () => {
  // Without record history the list reads by key, and a cursor over one
  // instance carries no instance set of its own: only the page binding stops
  // it being read against another set, which would skip rows.
  async function firstCursor(instances: string[]): Promise<string> {
    const page = await list(
      ports(seeded({ a: 3, b: 3 }, {}), instances),
      "limit=2",
      undefined,
    );
    if (page.next_cursor === undefined) throw new Error("no page cursor");
    return page.next_cursor;
  }
  const replay = (instances: string[], cursor: string) =>
    list(
      ports(seeded({ a: 3, b: 3 }, {}), instances),
      `limit=2&cursor=${encodeURIComponent(cursor)}`,
      undefined,
    );

  it("refuses a cursor from two instances replayed over one", async () => {
    const cursor = await firstCursor(["a", "b"]);
    await expect(replay(["a"], cursor)).rejects.toMatchObject({
      code: "invalid_cursor",
      status: 400,
    });
  });

  it("refuses a cursor from one instance replayed over another", async () => {
    const cursor = await firstCursor(["a"]);
    await expect(replay(["b"], cursor)).rejects.toMatchObject({
      code: "invalid_cursor",
      status: 400,
    });
  });

  it("still serves the next page over the same instances", async () => {
    const cursor = await firstCursor(["a", "b"]);
    const page = await replay(["a", "b"], cursor);
    expect(page.data).toHaveLength(2);
  });
});

describe("owner sync token on the unswitched (legacy) store", () => {
  // The legacy store's own token binds stream and epoch, not the instance
  // set, so only the outer token can tell a changed set apart.
  const seal = createCursorSeal(new Uint8Array(32).fill(9));
  const legacyPorts = (
    instances: string[],
    calls: string[],
  ): PdppRecordListPorts => ({
    accountMode: { read: () => "unswitched" },
    declarations,
    ownerInstances: () => instances,
    cursorSeal: seal,
    legacy: async (plan) => {
      calls.push(String(plan.query.changesSince));
      return {
        data: [],
        has_more: false,
        next_changes_since: "legacy-horizon",
      };
    },
  });
  const read = (p: PdppRecordListPorts, query: string) =>
    listPdppRecords(p, {
      url: `https://ps.test/v1/streams/posts/records?${query}`,
      stream: "posts",
      context: owner,
    });

  it("answers 410 over a changed instance set and never asks the store", async () => {
    const calls: string[] = [];
    const { body } = await read(
      legacyPorts(["a", "b"], calls),
      "changes_since=beginning",
    );
    const token = body.next_changes_since;
    if (typeof token !== "string") throw new Error("no sync token minted");
    const before = calls.length;
    await expect(
      read(
        legacyPorts(["a"], calls),
        `changes_since=${encodeURIComponent(token)}`,
      ),
    ).rejects.toMatchObject({ code: "cursor_expired", status: 410 });
    expect(calls.length).toBe(before);
  });

  it("hands the store its own token over the same instance set", async () => {
    const calls: string[] = [];
    const { body } = await read(
      legacyPorts(["b", "a"], calls),
      "changes_since=beginning",
    );
    const token = body.next_changes_since;
    if (typeof token !== "string") throw new Error("no sync token minted");
    await read(
      legacyPorts(["a", "b"], calls),
      `changes_since=${encodeURIComponent(token)}`,
    );
    expect(calls.at(-1)).toBe("legacy-horizon");
  });
});

describe("links and the token's own limit", () => {
  const seal = createCursorSeal(new Uint8Array(32).fill(3));
  const limited = (ids: string[]): PdppTokenContext => ({
    ...owner,
    instanceIds: ids,
  });
  /** A store that hands out a link of each kind and notes what it is asked. */
  function store(existing: string[]) {
    const asked: { cursor?: string; changesSince?: string }[] = [];
    const p: PdppRecordListPorts = {
      accountMode: { read: () => "unswitched" },
      declarations,
      // As the route does it: the token's limit, cut to what exists now.
      ownerInstances: (context) =>
        context.instanceIds?.filter((id) => existing.includes(id)) ?? existing,
      cursorSeal: seal,
      legacy: async (plan) => {
        asked.push({
          cursor: plan.query.cursor,
          changesSince: plan.query.changesSince,
        });
        return {
          data: [],
          has_more: true,
          next_cursor: "inner-page",
          ...(plan.query.changesSince !== undefined && {
            next_changes_since: "inner-sync",
          }),
        };
      },
    };
    return { p, asked };
  }
  const read = async (
    p: PdppRecordListPorts,
    context: PdppTokenContext,
    query: Record<string, string>,
  ) => {
    const { body } = await listPdppRecords(p, {
      url: `https://ps.test/v1/streams/posts/records?${new URLSearchParams(query)}`,
      stream: "posts",
      context,
    });
    return body as { next_cursor: string; next_changes_since: string };
  };
  const invalid = { code: "invalid_cursor", status: 400 };
  const expired = { code: "cursor_expired", status: 410 };

  it("refuses a sync link, and its page link, under a token of another scope", async () => {
    const { p, asked } = store(["a", "b"]);
    const start = { changes_since: "beginning" };
    const minted = await read(p, limited(["a", "b"]), start);
    const others = [limited(["a"]), limited(["a", "b", "c"]), owner];
    const before = asked.length;
    for (const context of others) {
      await expect(
        read(p, context, { changes_since: minted.next_changes_since }),
      ).rejects.toMatchObject(invalid);
      await expect(
        read(p, context, { ...start, cursor: minted.next_cursor }),
      ).rejects.toMatchObject(invalid);
    }
    expect(asked).toHaveLength(before);
    await read(p, limited(["b", "a"]), {
      changes_since: minted.next_changes_since,
    });
    expect(asked.at(-1)?.changesSince).toBe("inner-sync");
  });

  it.each([
    ["without a limit", owner],
    ["limited to both connections", limited(["a", "b"])],
  ])(
    "lets the same token %s start again when a connection is gone",
    async (_name, context) => {
      const start = { changes_since: "beginning" };
      const minted = await read(store(["a", "b"]).p, context, start);
      const later = store(["a"]);
      await expect(
        read(later.p, context, { changes_since: minted.next_changes_since }),
      ).rejects.toMatchObject(expired);
      await expect(
        read(later.p, context, { ...start, cursor: minted.next_cursor }),
      ).rejects.toMatchObject(expired);
      expect(later.asked).toEqual([]);
    },
  );

  // v1.77.2 named the connections it resolved in the binding and nowhere else.
  const earlier = (who: unknown[], changesSince?: string | null) => [
    PDPP_VERSION,
    who,
    "posts",
    null,
    null,
    "desc",
    null,
    ...(changesSince === undefined ? [] : [changesSince]),
  ];
  const earlierOwner = ["owner", "owner", null, ["a", "b"]];

  it.each([
    ["without a limit", owner],
    ["limited to both connections", limited(["a", "b"])],
  ])(
    "goes on from every link that v1.77.2 gave an owner's token %s",
    async (_name, context) => {
      const { p, asked } = store(["b", "a"]);
      const page = await seal.seal("page", earlier(earlierOwner, null), "p1");
      await read(p, context, { cursor: page });
      expect(asked.at(-1)).toEqual({ cursor: "p1", changesSince: undefined });

      const sync = await seal.seal("sync", earlier(earlierOwner), "s1");
      await read(p, context, { changes_since: sync });
      expect(asked.at(-1)).toEqual({ cursor: undefined, changesSince: "s1" });

      const syncPage = await seal.seal(
        "page",
        earlier(earlierOwner, sync),
        "p2",
      );
      await read(p, context, { changes_since: sync, cursor: syncPage });
      expect(asked.at(-1)).toEqual({ cursor: "p2", changesSince: "s1" });

      const later = store(["a"]);
      await expect(
        read(later.p, context, { cursor: page }),
      ).rejects.toMatchObject(invalid);
      expect(later.asked).toEqual([]);
    },
  );

  it("gives a plain page link in the form that v1.77.2 reads", async () => {
    const { next_cursor } = await read(store(["b", "a"]).p, owner, {});
    await expect(
      seal.open("page", earlier(earlierOwner, null), next_cursor),
    ).resolves.toBe("inner-page");
  });

  it("goes on from links that v1.77.2 gave under a grant", async () => {
    const context = {
      active: true,
      tokenKind: "client",
      grant: {
        grant_id: "grant-1",
        version: "0.1.0",
        source: { id: "source-1" },
        streams: [
          {
            name: "posts",
            instance_ids: ["a", "b"],
            fields: ["id"],
            required_fields: ["id"],
          },
        ],
      },
    } as unknown as PdppTokenContext;
    const { p, asked } = store(["a", "b"]);
    const who = ["grant", "grant-1"];
    const sync = await seal.seal("sync", earlier(who), "s1");
    const page = await seal.seal("page", earlier(who, null), "p1");
    await read(p, context, { changes_since: sync });
    expect(asked.at(-1)?.changesSince).toBe("s1");
    await read(p, context, { cursor: page });
    expect(asked.at(-1)?.cursor).toBe("p1");
  });
});
