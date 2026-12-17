import { describe, expect, it } from "vitest";
import { MiniSearchIndex, type SearchDocument } from "./index.js";

const documents: SearchDocument[] = [
  {
    id: "instagram-1",
    scope: "instagram.profile",
    source: "instagram",
    title: "Profile",
    text: "Ava builds ceramics and posts kiln notes.",
    preview: "Ava posts kiln notes",
    blockRef: "block://instagram/profile/1",
  },
  {
    id: "chatgpt-1",
    scope: "chatgpt.history",
    source: "chatgpt",
    title: "Chat history",
    text: "Planning notes about durable objects and workers.",
    preview: "Durable Objects planning",
    blockRef: "block://chatgpt/history/1",
  },
];

describe("MiniSearchIndex", () => {
  it("builds an index and finds matching documents", () => {
    const index = MiniSearchIndex.build(documents);

    const results = index.search({ query: "kiln" });

    expect(results).toHaveLength(1);
    expect(results[0]).toMatchObject({
      id: "instagram-1",
      scope: "instagram.profile",
      source: "instagram",
      title: "Profile",
      preview: "Ava posts kiln notes",
      blockRef: "block://instagram/profile/1",
    });
    expect(results[0].score).toBeGreaterThan(0);
    expect(results[0].terms).toContain("kiln");
  });

  it("adds documents after construction", () => {
    const index = MiniSearchIndex.empty();
    index.add([documents[0]]);

    expect(index.search({ query: "ceramics" })).toHaveLength(1);
    expect(index.search({ query: "durable" })).toHaveLength(0);

    index.add([documents[1]]);

    expect(index.search({ query: "durable" })).toHaveLength(1);
  });

  it("filters results by scope", () => {
    const index = MiniSearchIndex.build(documents);

    const results = index.search({
      query: "notes",
      scopes: ["chatgpt.history"],
    });

    expect(results.map((result) => result.id)).toEqual(["chatgpt-1"]);
  });

  it("round-trips through serialized storage", () => {
    const index = MiniSearchIndex.build(documents);
    const loaded = MiniSearchIndex.load(index.serialize());

    expect(loaded.search({ query: "workers" })[0]).toMatchObject({
      id: "chatgpt-1",
      scope: "chatgpt.history",
    });
  });

  it("does not match every document on stopwords or one-letter terms", () => {
    const index = MiniSearchIndex.build([
      {
        id: "notes-1",
        scope: "notes.plain",
        text: "The kiln is in the studio and it is hot",
      },
      {
        id: "notes-2",
        scope: "notes.plain",
        text: "The invoice is in the drawer and it is unpaid",
      },
    ]);

    expect(index.search({ query: "the" })).toEqual([]);
    expect(index.search({ query: "is it in the" })).toEqual([]);
    expect(index.search({ query: "a" })).toEqual([]);
    expect(index.search({ query: "kiln" }).map((hit) => hit.id)).toEqual([
      "notes-1",
    ]);
  });

  it("does not prefix-expand short terms into a match-everything query", () => {
    const index = MiniSearchIndex.build([
      {
        id: "notes-1",
        scope: "notes.plain",
        text: "invoices and inventory",
      },
      {
        id: "notes-2",
        scope: "notes.plain",
        text: "insurance renewal",
      },
    ]);

    // "in" would prefix-match both documents; "invo" is long enough to expand.
    expect(index.search({ query: "in" })).toEqual([]);
    expect(index.search({ query: "invo" }).map((hit) => hit.id)).toEqual([
      "notes-1",
    ]);
  });

  it("drops the weak tail of a multi-term query below the relevance floor", () => {
    const index = MiniSearchIndex.build([
      {
        id: "strong",
        scope: "notes.plain",
        text: "ceramic kiln firing schedule for the kiln",
      },
      {
        id: "weak",
        scope: "notes.plain",
        text: "firing questions about hiring and staffing and payroll and taxes",
      },
    ]);

    expect(index.search({ query: "kiln firing" }).map((hit) => hit.id)).toEqual(
      ["strong"],
    );
    expect(
      index
        .search({ query: "kiln firing", scoreFloor: false })
        .map((hit) => hit.id),
    ).toEqual(["strong", "weak"]);
  });

  it("finds the same once as with a whole index", () => {
    const words = [
      ..."mark marker marking market ma the kiln Kilns kil a x1".split(" "),
      ..."ΟΔΟΣ ΟΔΟΣ.Α οδος İstanbul ist straße it's foo_bar 日本語".split(" "),
      ..."“kiln” —marker— kiln\u2003mark 👋mark 𐄀kiln𐄀".split(" "),
    ];
    let seed = 7;
    const random = (n: number) =>
      (seed = (seed * 1_103_515_245 + 12_345) & 0x7fffffff) % n;
    const text = (length: number) =>
      Array.from({ length }, () => words[random(words.length)]!).join(
        [" ", "\n", ".", ", ", "/"][random(5)],
      );
    let hits = 0;
    for (let run = 0; run < 500; run += 1) {
      const documents = Array.from({ length: 1 + random(10) }, (_, id) => {
        const body = text(random(30));
        return {
          id: `d${id}`,
          scope: "notes.plain",
          title: `$.data[${id}]`,
          text: body,
          preview: body.slice(0, random(60)),
        };
      });
      const query = {
        query: text(1 + random(3)),
        limit: 1 + random(10),
        scoreFloor: random(2) === 0,
      };
      const found = MiniSearchIndex.build(documents).search(query);
      hits += found.length;
      expect(MiniSearchIndex.searchOnce(documents, query)).toEqual(found);
    }
    expect(hits).toBeGreaterThan(500);
  });

  it("indexes plain text documents without JSON/schema inference", () => {
    const index = MiniSearchIndex.build([
      {
        id: "plain-1",
        scope: "notes.plain",
        text: "free-form meeting transcript mentions quarterly billing",
      },
    ]);

    expect(index.search({ query: "quarterly billing" })[0]).toMatchObject({
      id: "plain-1",
      scope: "notes.plain",
    });
  });
});
