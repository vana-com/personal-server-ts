// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// TEST HOOK (lane h3): faults in the files the throwaway Personal Server keeps beside its authorization store.
// Active only when the launch sets VANA_TEST_HOOKS=1; the lifecycle fixtures add these members only then
// (vana-ps-lifecycle.ts, `withStoreFaultHooks`). Nothing here touches product code.
//
// The launcher only changes files in the state directory it owns, and only the file that holds the history anchor
// (`pdpp-auth.db.history-anchor.json`, packages/core/src/pdpp/store.ts). It never answers for the product: the
// verdict rests on what the server says over its ordinary routes afterwards.
//
//   loseHistory                    stop the server, remove the anchor file, start it again. The server checks the
//                                  anchor once, when it opens its store (docs/pdpp-durability-statement.md,
//                                  "Losing or corrupting the anchor file while the database survives"), so a file
//                                  removed under a running server would change nothing. The store then reads
//                                  `anchor_missing` and fails closed.
//   restoreAuthoritativeHistory    the owner's own recovery route, POST /pdpp/v1/owner/lifecycle/reestablish.
//   failNextTerminalEvidenceWrite  put a directory where the anchor file belongs, so the server's next anchor
//                                  replace (write a temporary file, rename it onto the anchor) fails while the
//                                  server runs. The anchor is put back right after the next owner write finishes,
//                                  so the fault covers that one write and nothing after it.

import { mkdir, rename, rmdir, rm } from "node:fs/promises";
import { join } from "node:path";
import { pdppRequest, ProductAnswer, stop } from "@pdpp/conformance-suite";

/** The file the history anchor lives in, beside the authorization store (packages/core/src/pdpp/store.ts). */
export const ANCHOR_FILE = "pdpp-auth.db.history-anchor.json";

const missing = (error: unknown): boolean =>
  typeof error === "object" && error !== null && "code" in error && error.code === "ENOENT";

interface FaultProcess {
  readonly baseUrl: string;
  readonly ownerBootstrapToken: string;
  readonly stateDir: string;
  restart(whileStopped?: (stateDir: string) => Promise<void>): Promise<void>;
}

/** What the server answered when it took an owner action while its history was not current: accepted, pending. */
export function acceptedAsPending(
  status: number,
  body: unknown,
  grantIds: readonly string[],
): boolean {
  if (status !== 202 || typeof body !== "object" || body === null) return false;
  const result = (body as { result?: unknown }).result;
  if (typeof result !== "object" || result === null) return false;
  const { complete, statement, grants } = result as { complete?: unknown; statement?: unknown; grants?: unknown };
  return (
    complete === false &&
    typeof statement === "string" && statement.length > 0 &&
    Array.isArray(grants) &&
    grantIds.every((id) => grants.some((row) =>
      typeof row === "object" && row !== null &&
      (row as { grant_id?: unknown }).grant_id === id && (row as { state?: unknown }).state === "pending"))
  );
}

/** `loseHistory` and `restoreAuthoritativeHistory` for one throwaway server. */
export function historyLossMembers(process: FaultProcess) {
  return {
    loseHistory: async (): Promise<void> => {
      let removed = false;
      await process.restart(async (stateDir) => {
        try {
          await rm(join(stateDir, ANCHOR_FILE));
          removed = true;
        } catch (error) {
          if (!missing(error)) throw error;
        }
      });
      // A store that never wrote an anchor is a fresh store to the server, not a lost history: nothing was lost.
      if (!removed)
        throw stop.fixture("history-anchor-present", "A history anchor file the throwaway server had written before the loss");
    },
    restoreAuthoritativeHistory: async (): Promise<void> => {
      const url = `${process.baseUrl}/pdpp/v1/owner/lifecycle/reestablish`;
      // The whole-server owner credential of the current boot; owners' choices for grants that need one stay "keep".
      const reply = await pdppRequest(process.baseUrl, "/pdpp/v1/owner/lifecycle/reestablish", {
        method: "POST",
        token: process.ownerBootstrapToken,
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ disposition: "keep" }),
      });
      if (reply.status !== 200)
        throw new ProductAnswer("restoreAuthoritativeHistory", {
          status: reply.status,
          body: reply.json,
          headers: reply.headers,
          request: { method: "POST", url },
        });
    },
  };
}

/** `failNextTerminalEvidenceWrite`, and the wrapper that ends the fault after the one owner write it was armed for. */
export function terminalEvidenceFault(process: Pick<FaultProcess, "stateDir">) {
  const anchor = () => join(process.stateDir, ANCHOR_FILE);
  const aside = () => `${anchor()}.aside`;
  let armed: { readonly moved: boolean } | undefined;

  const heal = async (): Promise<void> => {
    const current = armed;
    armed = undefined;
    if (!current) return;
    await rmdir(anchor());
    if (current.moved) await rename(aside(), anchor());
  };

  return {
    failNextTerminalEvidenceWrite: async (): Promise<void> => {
      if (armed) throw new Error("A terminal evidence fault is already armed");
      let moved = false;
      try {
        await rename(anchor(), aside());
        moved = true;
      } catch (error) {
        if (!missing(error)) throw error;
      }
      await mkdir(anchor());
      armed = { moved };
    },
    /** Run an owner write; if the fault was armed, it ends when that write has answered, whatever the answer. */
    guard: <Args extends unknown[], Result>(write: (...args: Args) => Promise<Result>) =>
      async (...args: Args): Promise<Result> => {
        if (!armed) return await write(...args);
        try {
          return await write(...args);
        } finally {
          await heal();
        }
      },
  };
}
