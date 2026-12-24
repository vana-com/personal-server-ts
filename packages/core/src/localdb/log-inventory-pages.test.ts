import { expect, it, vi } from "vitest";
import type { VersionInventoryClient } from "../additions/version-inventory.js";
import { pagedInventory } from "./log-inventory-pages.js";

const scope = "pdpp.fixture~.~log";

function gateway(newest: number) {
  const state = { newest };
  const page = vi.fn(
    async (asked: string, { after = "0", limit = 100 } = {}) => {
      const first = Number(after) + 1;
      const last = Math.min(state.newest, first + limit - 1);
      const versions = Array.from(
        { length: Math.max(0, last - first + 1) },
        (_, i) => ({ expectedVersion: String(first + i), scope: asked }),
      );
      const hasMore = last < state.newest;
      return {
        data: { scope: asked, versions },
        pagination: {
          limit,
          hasMore,
          nextAfter: hasMore ? String(last) : null,
        },
      };
    },
  );
  return { state, page };
}
const read = async (
  inventory: Pick<VersionInventoryClient, "page">,
  position: number,
  asked = scope,
) =>
  (
    await inventory.page(asked, { after: String(position - 1), limit: 1 })
  ).data.versions.find((v) => v.expectedVersion === String(position));

it("reads 150 versions in turn with two requests", async () => {
  const remote = gateway(150);
  const paged = pagedInventory(
    remote as unknown as Pick<VersionInventoryClient, "page">,
  );
  for (let position = 1; position <= 150; position++)
    expect(await read(paged, position)).toMatchObject({ scope });
  expect(remote.page).toHaveBeenCalledTimes(2);
});

it("asks again for a version its page did not hold, and keeps scopes apart", async () => {
  const remote = gateway(2);
  const paged = pagedInventory(
    remote as unknown as Pick<VersionInventoryClient, "page">,
  );
  expect(await read(paged, 2)).toBeDefined();
  expect(await read(paged, 3)).toBeUndefined();
  remote.state.newest = 3;
  expect(await read(paged, 3)).toBeDefined();
  expect(await read(paged, 1, "other.~log")).toMatchObject({
    scope: "other.~log",
  });
});
