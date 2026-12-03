import { afterEach, expect, it, vi } from "vitest";
import {
  createSaveWorkAdmission,
  shareBackgroundWaitBudget,
} from "./save-work-admission.js";

afterEach(() => vi.useRealTimers());

it("admits the oldest waiting phase at its original deadline during a second save", async () => {
  vi.useFakeTimers();
  const admission = createSaveWorkAdmission({ maxBackgroundWaitMs: 10 });
  const firstSave = Promise.withResolvers<void>();
  const secondSave = Promise.withResolvers<void>();
  const olderPhase = Promise.withResolvers<void>();
  const started: string[] = [];
  const first = admission.foreground(() => firstSave.promise, {
    maxHoldMs: 100,
  });
  const older = admission.background(async () => {
    started.push("older");
    return olderPhase.promise;
  });

  await vi.advanceTimersByTimeAsync(8);
  expect(started).toEqual([]);

  const second = admission.foreground(() => secondSave.promise, {
    maxHoldMs: 100,
  });
  const younger = admission.background(async () => {
    started.push("younger");
  });
  firstSave.resolve();
  await first;

  await vi.advanceTimersByTimeAsync(2);
  expect(started).toEqual(["older"]);

  secondSave.resolve();
  await Promise.all([second, younger]);
  expect(started).toEqual(["older", "younger"]);
  olderPhase.resolve();
  await older;
});

it("keeps seven seconds of wait for a later save after spending three on the first", async () => {
  vi.useFakeTimers();
  const admission = createSaveWorkAdmission();
  const operation = shareBackgroundWaitBudget(admission.background)!;

  const first = Promise.withResolvers<void>();
  const firstSave = admission.foreground(() => first.promise, {
    maxHoldMs: 20_000,
  });
  const started: string[] = [];
  const firstPhase = operation(async () => {
    started.push("first phase");
  });
  await vi.advanceTimersByTimeAsync(1_000);
  const parallelPhase = operation(async () => {
    started.push("parallel phase");
  });
  await vi.advanceTimersByTimeAsync(2_000);
  expect(started).toEqual([]);
  first.resolve();
  await Promise.all([firstSave, firstPhase, parallelPhase]);
  expect(started).toEqual(["first phase", "parallel phase"]);

  await vi.advanceTimersByTimeAsync(27_000);
  const second = Promise.withResolvers<void>();
  const secondSave = admission.foreground(() => second.promise, {
    maxHoldMs: 20_000,
  });
  started.length = 0;
  const younger = admission.background(async () => {
    started.push("younger");
  });
  const continuation = operation(async () => {
    started.push("continuation");
  });

  await vi.advanceTimersByTimeAsync(6_999);
  expect(started).toEqual([]);
  await vi.advanceTimersByTimeAsync(1);
  expect(started).toEqual(["younger", "continuation"]);
  await continuation;

  second.resolve();
  await Promise.all([secondSave, younger]);
  expect(started).toEqual(["younger", "continuation"]);
});

it("counts a parallel phase's remaining wait after another phase enters with the FIFO prefix", async () => {
  vi.useFakeTimers();
  const admission = createSaveWorkAdmission({ maxBackgroundWaitMs: 10 });
  const operation = shareBackgroundWaitBudget(admission.background)!;
  const nearDeadline = shareBackgroundWaitBudget(admission.background)!;
  const hold = () => {
    const save = Promise.withResolvers<void>();
    const held = admission.foreground(() => save.promise, { maxHoldMs: 100 });
    return async () => {
      save.resolve();
      await held;
    };
  };

  const releaseFirst = hold();
  const prep = nearDeadline(async () => {});
  await vi.advanceTimersByTimeAsync(8);
  await releaseFirst();
  await prep;

  const releaseSecond = hold();
  const first = operation(async () => {});
  const due = nearDeadline(async () => {});
  const runParallel = vi.fn(async () => {});
  const parallel = operation(runParallel);
  await vi.advanceTimersByTimeAsync(2);
  await Promise.all([first, due]);
  expect(runParallel).not.toHaveBeenCalled();
  await vi.advanceTimersByTimeAsync(3);
  await releaseSecond();
  await parallel;

  const releaseThird = hold();
  const runContinuation = vi.fn(async () => {});
  const continuation = operation(runContinuation);
  await vi.advanceTimersByTimeAsync(4);
  expect(runContinuation).not.toHaveBeenCalled();
  await vi.advanceTimersByTimeAsync(1);
  expect(runContinuation).toHaveBeenCalledOnce();
  await continuation;
  await releaseThird();
});

it.each(["success", "failure"])(
  "releases the hold when the save completes with %s",
  async (outcome) => {
    vi.useFakeTimers();
    const admission = createSaveWorkAdmission();
    const save = Promise.withResolvers<string>();
    const failure = new Error("save failed");
    const foreground = admission.foreground(() => save.promise, {
      maxHoldMs: 5_000,
    });
    const observeSave =
      outcome === "success"
        ? expect(foreground).resolves.toBe("saved")
        : expect(foreground).rejects.toBe(failure);
    const background = admission.background(async () => "read");

    if (outcome === "success") save.resolve("saved");
    else save.reject(failure);

    await observeSave;
    await expect(background).resolves.toBe("read");
    expect(vi.getTimerCount()).toBe(0);
  },
);

it.each(["expiry", "abort"])(
  "allows background entry after %s while the save is still running",
  async (release) => {
    vi.useFakeTimers();
    const admission = createSaveWorkAdmission();
    const save = Promise.withResolvers<string>();
    const controller = new AbortController();
    const foreground = admission.foreground(() => save.promise, {
      maxHoldMs: 100,
      signal: controller.signal,
    });
    const background = admission.background(async () => "read");

    if (release === "expiry") await vi.advanceTimersByTimeAsync(100);
    else controller.abort();

    await expect(background).resolves.toBe("read");
    expect(vi.getTimerCount()).toBe(0);
    save.resolve("saved");
    await expect(foreground).resolves.toBe("saved");
  },
);

it("closes queued entry and leaves admitted work able to finish", async () => {
  vi.useFakeTimers();
  const admission = createSaveWorkAdmission();
  const save = Promise.withResolvers<string>();
  const read = Promise.withResolvers<string>();
  const runRead = vi.fn(() => read.promise);
  const background = admission.background(runRead);
  await Promise.resolve();
  expect(runRead).toHaveBeenCalledOnce();

  const foreground = admission.foreground(() => save.promise, {
    maxHoldMs: 1_000,
  });
  const doNotStart = vi.fn(async () => {});
  const queued = admission.background(doNotStart);
  const rejectedQueue = expect(queued).rejects.toThrow("admission is closed");
  admission.close();
  admission.close();

  await rejectedQueue;
  await expect(admission.background(doNotStart)).rejects.toThrow(
    "admission is closed",
  );
  await expect(
    admission.foreground(doNotStart, { maxHoldMs: 1_000 }),
  ).rejects.toThrow("admission is closed");
  expect(doNotStart).not.toHaveBeenCalled();
  expect(vi.getTimerCount()).toBe(0);

  read.resolve("read");
  await expect(background).resolves.toBe("read");
  save.resolve("saved");
  await expect(foreground).resolves.toBe("saved");
});

it("rejects an already aborted save without starting a hold", async () => {
  vi.useFakeTimers();
  const admission = createSaveWorkAdmission();
  const reason = new Error("save cancelled");
  const doNotStart = vi.fn(async () => {});

  await expect(
    admission.foreground(doNotStart, {
      maxHoldMs: 1_000,
      signal: AbortSignal.abort(reason),
    }),
  ).rejects.toBe(reason);

  expect(doNotStart).not.toHaveBeenCalled();
  expect(vi.getTimerCount()).toBe(0);
  await expect(admission.background(async () => "read")).resolves.toBe("read");
});
