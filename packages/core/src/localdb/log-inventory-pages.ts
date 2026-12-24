import type { VersionInventoryClient } from "../additions/version-inventory.js";

type Page = Awaited<ReturnType<VersionInventoryClient["page"]>>;

const PAGE_ROWS = 100;

/**
 * Answers one-version reads from pages of 100, for one load of a log. A reader
 * that starts from an empty database asks for every position in turn. Rows are
 * as old as their page, so a new load needs a new one of these. A version that
 * a page does not hold is always asked for again, never reported as missing.
 */
export function pagedInventory<T extends Pick<VersionInventoryClient, "page">>(
  inventory: T,
): T {
  const held = new Map<string, Page>();
  return {
    ...inventory,
    async page(scope, paging = {}) {
      const { after = "0", limit } = paging;
      if (limit !== 1) return inventory.page(scope, paging);
      const next = String(BigInt(after) + 1n);
      const answer = (page: Page | undefined): Page | undefined => {
        const row = page?.data.versions.find((v) => v.expectedVersion === next);
        return (
          row && {
            data: { ...page!.data, versions: [row] },
            pagination: { limit: 1, hasMore: false, nextAfter: null },
          }
        );
      };
      const known = answer(held.get(scope));
      if (known) return known;
      const page = await inventory.page(scope, { ...paging, limit: PAGE_ROWS });
      held.set(scope, page);
      return answer(page) ?? page;
    },
  };
}
