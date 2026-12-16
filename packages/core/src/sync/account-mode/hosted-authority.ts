/**
 * The account-mode authority of a server that no signed-in host feeds: it asks
 * for the owner's switch receipt itself (`cutover-read.ts`).
 *
 * The record stays the one in `authority.ts`. This wrapper adds when an Off may
 * be used. Nothing announces a switch to such a server, so an Off holds only
 * until the next `refresh`, and only if that refresh succeeded. An On needs no
 * refresh: a receipt is permanent.
 *
 * - `refresh` never rejects. After it, `read` gives the mode to serve by:
 *   `legacy` only if the last check confirmed it, else `streams` or `unknown`.
 * - A caller never gets a check that began before it asked: one that arrives
 *   while a check runs shares the next one with every other such caller.
 * - An Off or `unknown` posted from outside is not used as an answer. It only
 *   causes a check. An On from outside latches as it always did.
 */
import {
  UNKNOWN_DECISION,
  normalizeOwner,
  type ModeDecision,
  type RefuseDecision,
} from "./record.js";
import type { ModeAuthority, createModeAuthority } from "./authority.js";
import type { CutoverAnswer } from "./cutover-read.js";

export interface HostedModeAuthorityOptions {
  authority: ReturnType<typeof createModeAuthority>;
  owner: string;
  /** Throws when the mode could not be established. */
  readCutover: () => Promise<CutoverAnswer>;
  /** Called after an answer took effect, before `refresh` resolves. */
  onAnswer?: () => Promise<void>;
  onWarning?: (message: string, detail?: unknown) => void;
}

export interface HostedModeAuthority extends ModeAuthority {
  /** Establish the mode as of now. Call before each read is served. */
  refresh(): Promise<void>;
}

export function createHostedModeAuthority(
  options: HostedModeAuthorityOptions,
): HostedModeAuthority {
  const { authority, readCutover } = options;
  const owner = normalizeOwner(options.owner);
  /** The last check read "not switched". */
  let offConfirmed = false;
  /** A receipt was verified. The record may still lack it if a save failed. */
  let receiptSeen = false;
  let running: Promise<void> | null = null;
  let next: Promise<void> | null = null;

  const isStreams = () => authority.read(owner).kind === "streams";
  const mayUseLegacy = (asked: string) =>
    typeof asked === "string" &&
    normalizeOwner(asked) === owner &&
    offConfirmed &&
    !receiptSeen;
  const limit = (asked: string, decision: ModeDecision): ModeDecision =>
    decision.kind === "legacy" && !mayUseLegacy(asked)
      ? UNKNOWN_DECISION
      : decision;

  const submit = (state: "on" | "off") =>
    authority.submitEvidence({
      owner,
      state,
      generation: authority.generation(owner) ?? 0,
    });

  async function check(): Promise<void> {
    try {
      await authority.ready;
      if (isStreams()) return;
      if (receiptSeen || (await readCutover()) === "switched") {
        receiptSeen = true;
        await submit("on");
      } else {
        // An Off that already stands is not sent again: an answer being
        // applied refuses the legacy writes that run beside it.
        if (authority.legacyWriteDecision(owner).kind !== "legacy")
          await submit("off");
        offConfirmed = true;
      }
      await options.onAnswer?.();
    } catch (error) {
      offConfirmed = false;
      options.onWarning?.("the account mode could not be checked", error);
    }
  }

  function start(): Promise<void> {
    running = check().finally(() => {
      running = null;
    });
    return running;
  }

  function refresh(): Promise<void> {
    if (isStreams()) return Promise.resolve();
    if (next) return next;
    if (!running) return start();
    next = running.then(() => {
      next = null;
      return start();
    });
    return next;
  }

  return {
    ready: authority.ready,
    refresh,
    read: (asked) => limit(asked, authority.read(asked)),
    legacyWriteDecision: (asked) =>
      limit(asked, authority.legacyWriteDecision(asked)),
    async submitEvidence(input) {
      if (input.state === "on") {
        await authority.submitEvidence(input);
        await options.onAnswer?.();
      } else {
        await refresh();
      }
      return limit(input.owner, authority.legacyWriteDecision(input.owner));
    },
    async commitLegacy<T>(asked: string, write: () => T | Promise<T>) {
      // Judged again under the lock, with no await before the write starts.
      let refused: RefuseDecision | null = null;
      const result = await authority.commitLegacy<T>(asked, () => {
        if (mayUseLegacy(asked)) return write();
        refused = UNKNOWN_DECISION as RefuseDecision;
        return undefined as T;
      });
      return refused ? { ok: false as const, decision: refused } : result;
    },
    commitRemoval: (work) => authority.commitRemoval(work),
    close: () => authority.close(),
  };
}
