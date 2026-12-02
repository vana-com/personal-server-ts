import { expect, it } from "vitest";
import type { PersonalServerReadFulfillment } from "@opendatalabs/personal-server-ts-core/api";
import { createAccessReporter } from "./access-reporter.js";

const sample = (i: number): PersonalServerReadFulfillment => ({
  builder: "0x1111111111111111111111111111111111111111",
  grantId: "fixture-grant",
  logId: `fixture-${i}`,
  outcome: "served",
  scope: "fixture.profile",
  servedAt: "2026-11-28T12:00:00.000Z",
  source: "mcp",
});

it("shares the same drain while delivery is stalled and stays reusable afterwards", async () => {
  let firstStarted!: () => void;
  let releaseFirst!: () => void;
  const started = new Promise<void>((resolve) => {
    firstStarted = resolve;
  });
  const gate = new Promise<void>((resolve) => {
    releaseFirst = resolve;
  });
  const delivered: string[][] = [];
  const reporter = createAccessReporter({
    agentEndpoint: "http://fixture.invalid",
    accessToken: "inert-fixture",
    chainId: 14_800,
    fetch: async (_url, init) => {
      delivered.push(
        JSON.parse(String(init?.body)).records.map(
          (r: { logId: string }) => r.logId,
        ),
      );
      if (delivered.length === 1) {
        firstStarted();
        await gate;
      }
      return new Response(null, { status: 202 });
    },
  });

  await reporter.report(sample(0));
  const active = reporter.flush();
  await started;
  let joined: Promise<void>[] = [];
  try {
    for (let i = 1; i <= 51; i++) await reporter.report(sample(i));
    joined = Array.from({ length: 40 }, () => reporter.flush());
    for (const call of joined) expect(call).toBe(active);
    expect(delivered).toEqual([["fixture-0"]]);
  } finally {
    releaseFirst();
    await Promise.all([active, ...joined]);
  }

  await reporter.report(sample(52));
  await reporter.flush();
  await reporter.stop();
  expect(delivered.flat()).toEqual(
    Array.from({ length: 53 }, (_, i) => `fixture-${i}`),
  );
  expect(delivered.map((batch) => batch.length)).toEqual([1, 50, 1, 1]);
});
