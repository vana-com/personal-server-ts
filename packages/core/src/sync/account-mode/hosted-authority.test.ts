import { describe, expect, it, vi } from "vitest";
import { createModeAuthority } from "./authority.js";
import { MODE_CHECK_LIMIT_MS, type CutoverAnswer } from "./cutover-read.js";
import { createHostedModeAuthority } from "./hosted-authority.js";
import {
  createMemoryModeRecordStore,
  type AccountModeRecord,
  type ModeRecordStore,
} from "./record.js";

const owner = "0xAaAaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const key = owner.toLowerCase();

function hosted(
  readCutover: (limitMs: number, stop: AbortSignal) => Promise<CutoverAnswer>,
  store: ModeRecordStore = createMemoryModeRecordStore(),
) {
  const onAnswer = vi.fn(async () => {});
  return {
    onAnswer,
    mode: createHostedModeAuthority({
      authority: createModeAuthority({ store }),
      owner,
      readCutover,
      onAnswer,
    }),
  };
}
const saved = (record: AccountModeRecord) =>
  createMemoryModeRecordStore([[key, record]]);
const off: AccountModeRecord = { answer: "off", generation: 0, receivedAt: 1 };
const on: AccountModeRecord = { answer: "on", generation: 0, receivedAt: 1 };

/** A Gateway whose answers the test releases one by one. */
function manualGateway() {
  const calls: {
    resolve: (answer: CutoverAnswer) => void;
    reject: (error: Error) => void;
  }[] = [];
  const read = vi.fn(
    () =>
      new Promise<CutoverAnswer>((resolve, reject) =>
        calls.push({ resolve, reject }),
      ),
  );
  return { calls, read };
}
const tick = () => new Promise((resolve) => setTimeout(resolve, 0));

describe("hosted mode authority", () => {
  it("is unknown until a check, then legacy, and admits legacy writes", async () => {
    const { mode, onAnswer } = hosted(async () => "unswitched");
    expect(mode.read(owner).kind).toBe("refuse");
    await mode.refresh();
    expect(mode.read(owner).kind).toBe("legacy");
    expect(onAnswer).toHaveBeenCalled();
    await expect(mode.commitLegacy(owner, () => 7)).resolves.toEqual({
      ok: true,
      value: 7,
    });
    expect(mode.read("0x1").kind).toBe("refuse");
  });

  it("does not trust a saved Off before its own check", async () => {
    const { mode } = hosted(async () => {
      throw new Error("down");
    }, saved(off));
    await mode.ready;
    const write = vi.fn();
    for (let pass = 0; pass < 2; pass += 1) {
      expect(mode.read(owner).kind).toBe("refuse");
      expect(mode.legacyWriteDecision(owner).kind).toBe("refuse");
      await expect(mode.commitLegacy(owner, write)).resolves.toMatchObject({
        ok: false,
        decision: { code: "ACCOUNT_MODE_UNKNOWN" },
      });
      await mode.refresh();
    }
    expect(write).not.toHaveBeenCalled();
  });

  it("stops serving legacy on the check after a switch, for good, with no more reads", async () => {
    let answer: CutoverAnswer = "unswitched";
    const read = vi.fn(async () => answer);
    const store = createMemoryModeRecordStore();
    const { mode } = hosted(read, store);
    await mode.refresh();
    expect(mode.read(owner).kind).toBe("legacy");
    answer = "switched";
    await mode.refresh();
    expect(mode.read(owner).kind).toBe("streams");
    expect(store.saved.get(key)?.answer).toBe("on");
    read.mockRejectedValue(new Error("down"));
    await mode.refresh();
    expect(mode.read(owner).kind).toBe("streams");
    expect(read).toHaveBeenCalledTimes(2);
  });

  it("falls back to unknown, never legacy, when a later check fails, and recovers", async () => {
    const read = vi
      .fn<() => Promise<CutoverAnswer>>()
      .mockResolvedValueOnce("unswitched")
      .mockRejectedValueOnce(new Error("down"))
      .mockResolvedValue("unswitched");
    const { mode } = hosted(read);
    await mode.refresh();
    await mode.refresh();
    expect(mode.read(owner)).toMatchObject({ code: "ACCOUNT_MODE_UNKNOWN" });
    await mode.refresh();
    expect(mode.read(owner).kind).toBe("legacy");
  });

  it("never serves a caller by a check that began before it, and shares the next one", async () => {
    const gateway = manualGateway();
    const { mode } = hosted(gateway.read);
    const first = mode.refresh();
    await tick();
    expect(gateway.calls).toHaveLength(1);
    // The switch happens now: the first answer is already old.
    const later = [mode.refresh(), mode.refresh(), mode.refresh()];
    const seen = later.map((wait) => wait.then(() => mode.read(owner).kind));
    gateway.calls[0]!.resolve("unswitched");
    await first;
    await tick();
    expect(gateway.calls).toHaveLength(2);
    gateway.calls[1]!.resolve("switched");
    await expect(Promise.all(seen)).resolves.toEqual([
      "streams",
      "streams",
      "streams",
    ]);
    expect(gateway.read).toHaveBeenCalledTimes(2);
  });

  it("keeps a saved On without asking", async () => {
    const read = vi.fn(async (): Promise<CutoverAnswer> => "unswitched");
    const { mode } = hosted(read, saved(on));
    await mode.ready;
    await mode.refresh();
    expect(mode.read(owner).kind).toBe("streams");
    expect(read).not.toHaveBeenCalled();
  });

  it("does not serve legacy when a switch was seen and could not be saved", async () => {
    let answer: CutoverAnswer = "unswitched";
    let broken = false;
    const memory = createMemoryModeRecordStore();
    const read = vi.fn(async () => answer);
    const { mode } = hosted(read, {
      load: memory.load,
      save: async (who, record) => {
        if (broken) throw new Error("disk full");
        await memory.save(who, record);
      },
    });
    await mode.refresh();
    answer = "switched";
    broken = true;
    await mode.refresh();
    expect(mode.read(owner)).toMatchObject({ code: "ACCOUNT_MODE_UNKNOWN" });
    broken = false;
    await mode.refresh();
    expect(mode.read(owner).kind).toBe("streams");
    expect(read).toHaveBeenCalledTimes(2);
  });

  it("uses a posted Off only as a reason to check, whatever its generation", async () => {
    let answer: CutoverAnswer = "switched";
    const { mode } = hosted(async () => answer);
    await mode.refresh();
    answer = "unswitched";
    await expect(
      mode.submitEvidence({ owner, state: "off", generation: 9 }),
    ).resolves.toEqual({ kind: "streams" });
    const down = hosted(async () => {
      throw new Error("down");
    });
    await expect(
      down.mode.submitEvidence({ owner, state: "off" }),
    ).resolves.toMatchObject({ code: "ACCOUNT_MODE_UNKNOWN" });
    await expect(
      down.mode.submitEvidence({ owner, state: "on" }),
    ).resolves.toEqual({ kind: "streams" });
  });

  it("lets a write that runs beside an unchanged check finish", async () => {
    const gateway = manualGateway();
    const { mode } = hosted(gateway.read);
    const first = mode.refresh();
    await tick();
    gateway.calls[0]!.resolve("unswitched");
    await first;
    const second = mode.refresh();
    await tick();
    await expect(mode.commitLegacy(owner, () => 1)).resolves.toMatchObject({
      ok: true,
    });
    gateway.calls[1]!.resolve("unswitched");
    await second;
  });

  it("takes the wait for a running check off the next one, so a caller waits one limit", async () => {
    const limits: number[] = [];
    const { mode } = hosted((limitMs) => {
      limits.push(limitMs);
      return new Promise((_, reject) =>
        setTimeout(() => reject(new Error("down")), 60),
      );
    });
    await Promise.all([mode.refresh(), tick().then(() => mode.refresh())]);
    expect(limits).toHaveLength(2);
    expect(limits[0]).toBe(MODE_CHECK_LIMIT_MS);
    expect(limits[1]).toBeGreaterThan(0);
    expect(limits[1]).toBeLessThanOrEqual(MODE_CHECK_LIMIT_MS - 30);
  });

  it("stops its running check when it closes, and is closed only after it", async () => {
    let stop: AbortSignal | undefined;
    let ended = false;
    const { mode } = hosted((_limitMs, signal) => {
      stop = signal;
      return new Promise((_, reject) =>
        signal.addEventListener("abort", () =>
          setTimeout(() => {
            ended = true;
            reject(signal.reason as Error);
          }, 10),
        ),
      );
    });
    const checking = mode.refresh();
    await tick();
    await mode.close();
    expect(stop?.aborted).toBe(true);
    expect(ended).toBe(true);
    await checking;
    expect(mode.read(owner).kind).toBe("refuse");
  });
});
