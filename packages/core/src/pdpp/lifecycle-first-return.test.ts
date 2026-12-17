import { describe, expect, it } from "vitest";
import type { AnchoredErasure, PendingOwnerAction } from "./history.js";
import { replyWithAnchoredErasures } from "./lifecycle.js";

const now = new Date("2026-12-10T12:00:00Z");
const erase: AnchoredErasure = {
  grant_id: "fixture_grant",
  client_id: "fixture_client",
  instruction_id: "fixture_instruction",
  accepted_at: "2026-12-10T11:00:00Z",
  effective_at: "2026-12-10T11:00:00Z",
  stop_use_by: "2026-12-10T12:00:00Z",
  read_state: "revoked",
  ended_at: "2026-12-10T11:00:00Z",
};

describe("receipt before the anchored erasure reply", () => {
  function journal(accept: boolean) {
    const stored: PendingOwnerAction[] = [];
    const appendBatch = (actions: readonly PendingOwnerAction[]) => {
      if (!accept) throw Error("fixture receipt was refused");
      stored.push(...actions);
    };
    return {
      stored,
      list: () => [...stored],
      append: (action: PendingOwnerAction) => appendBatch([action]),
      appendBatch,
    };
  }

  it("returns the storage-failure response instead of an unrecorded instruction", () => {
    const pending = journal(false);
    const reply = replyWithAnchoredErasures([erase], now, pending);
    expect(reply).toEqual({
      status: 503,
      body: {
        error: "temporarily_unavailable",
        error_description: "the lifecycle state could not be recorded",
      },
      retryAfterSeconds: 5,
    });
    expect(pending.stored).toHaveLength(0);
  });

  it("returns an effective instruction when it recorded one first return", () => {
    const pending = journal(true);
    const reply = replyWithAnchoredErasures([erase], now, pending);
    expect(reply.status).toBe(200);
    if (reply.status !== 200) return;
    expect(reply.body.grants[0]).toMatchObject({
      held_data: "erase",
      erasure: { instruction_id: erase.instruction_id },
    });
    expect(pending.stored).toMatchObject([
      {
        kind: "first_return",
        action: erase.instruction_id,
        recorded_at: now.toISOString(),
      },
    ]);
  });

  it("does not add a second first return for a logged instruction", () => {
    const pending = journal(true);
    replyWithAnchoredErasures([erase], now, pending);
    expect(replyWithAnchoredErasures([erase], now, pending).status).toBe(200);
    expect(pending.stored).toHaveLength(1);
  });

  it("does not return a partial response when a batch cannot be saved", () => {
    const other = {
      ...erase,
      grant_id: "fixture_second",
      instruction_id: "fixture_second_instruction",
    };
    const pending = journal(false);
    expect(replyWithAnchoredErasures([erase, other], now, pending).status).toBe(
      503,
    );
    expect(pending.stored).toHaveLength(0);
  });
});
