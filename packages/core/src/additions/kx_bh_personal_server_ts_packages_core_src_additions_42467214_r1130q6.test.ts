import { expect, it } from "vitest";
import {
  projectPortableAdditionsByLocalDay,
  type AdditionsSummary,
} from "./summary.js";

it("keeps exact historical daily totals in a UTC-equivalent timezone", () => {
  const summary: AdditionsSummary = {
    version: 1,
    coverage: "complete",
    through: {},
    fineSince: "2026-11-25T00:00:00.000Z",
    daily: [{ date: "2026-11-24", added: 5 }],
    buckets: [],
    timezone: "UTC",
    total: 5,
    days: [],
    trackedSince: null,
    partial: false,
    scopes: [],
  };
  const now = new Date("2026-11-24T12:00:00Z");
  const expected = {
    coverage: "complete",
    days: [{ date: "2026-11-24", added: 5 }],
  };
  expect(projectPortableAdditionsByLocalDay(summary, "UTC", 1, now)).toEqual(
    expected,
  );
  expect(
    projectPortableAdditionsByLocalDay(summary, "Etc/UTC", 1, now),
  ).toEqual(expected);
  expect(
    projectPortableAdditionsByLocalDay(summary, "America/Chicago", 1, now),
  ).toEqual({ coverage: "partial", days: null });
});
