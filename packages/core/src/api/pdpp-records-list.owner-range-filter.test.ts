import { describe, expect, it } from "vitest";
import type { PdppTokenContext } from "../ports/pdpp-auth.js";
import type {
  StreamDeclaration,
  StreamDeclarationRegistry,
} from "../storage/pdpp-records/stream-declaration.js";
import {
  listPdppRecords,
  type PdppRecordListPorts,
  type RecordListPlan,
} from "./pdpp-records-list.js";

const owner: PdppTokenContext = {
  active: true,
  tokenKind: "owner",
  subjectId: "owner",
};

/** A `payments` stream whose declaration says `amount` is, or is not, range-filterable. */
function declaration(rangeFilters: Record<string, string[]>) {
  return {
    name: "payments",
    schema: {
      type: "object",
      properties: { amount: { type: "number" }, label: { type: "string" } },
    },
    query: { range_filters: rangeFilters },
  } as unknown as StreamDeclaration;
}

/**
 * Two owned instances of the same stream, each with its own declaration. The
 * unswitched reader hands the list plan to the host, so the test reads the
 * range predicate the plan carries.
 */
function ports(byInstance: Record<string, StreamDeclaration>) {
  const registry: StreamDeclarationRegistry = {
    get: () => Object.values(byInstance)[0],
    forInstance: (instance) => byInstance[instance],
    declares: () => true,
    list: () => Object.values(byInstance),
  };
  let plan: RecordListPlan | undefined;
  const p: PdppRecordListPorts = {
    accountMode: { read: () => "unswitched" },
    declarations: registry,
    ownerInstances: () => Object.keys(byInstance),
    legacy: async (received) => {
      plan = received;
      return { object: "list", data: [], has_more: false };
    },
  };
  return { p, plan: () => plan };
}

async function filterFor(
  fixture: ReturnType<typeof ports>,
  query: string,
): Promise<(amount: number) => boolean> {
  await listPdppRecords(fixture.p, {
    url: `https://ps.test/v1/streams/payments/records?${query}`,
    stream: "payments",
    context: owner,
    prefer: undefined,
  });
  const keep = fixture.plan()?.ownerFilter;
  if (!keep) throw new Error("the read carried no range predicate");
  return (amount) => keep({ data: { amount } });
}

describe("owner range filter across several owned instances of one stream", () => {
  it("serves a filter every instance declares", async () => {
    const same = declaration({ amount: ["gte"] });
    const keep = await filterFor(
      ports({ a: same, b: same }),
      "filter[amount][gte]=10",
    );
    expect([keep(5), keep(20)]).toEqual([false, true]);
  });

  it("refuses a filter that only one instance declares", async () => {
    const fixture = ports({
      a: declaration({ amount: ["gte"] }),
      b: declaration({}),
    });
    await expect(
      filterFor(fixture, "filter[amount][gte]=10"),
    ).rejects.toMatchObject({
      code: "invalid_request",
      param: "filter[amount][gte]",
    });
  });

  it("refuses an operator that only one instance declares", async () => {
    const fixture = ports({
      a: declaration({ amount: ["gte", "lt"] }),
      b: declaration({ amount: ["gte"] }),
    });
    await expect(
      filterFor(fixture, "filter[amount][lt]=10"),
    ).rejects.toMatchObject({ code: "invalid_request" });
  });

  it("refuses a value that suits only one of the instances field kinds", async () => {
    const date = {
      ...declaration({ amount: ["gte"] }),
      schema: {
        type: "object",
        properties: { amount: { type: "string", format: "date" } },
      },
    } as unknown as StreamDeclaration;
    const fixture = ports({ a: date, b: declaration({ amount: ["gte"] }) });
    await expect(
      filterFor(fixture, "filter[amount][gte]=2020-01-01"),
    ).rejects.toMatchObject({ code: "invalid_request" });
  });
});
