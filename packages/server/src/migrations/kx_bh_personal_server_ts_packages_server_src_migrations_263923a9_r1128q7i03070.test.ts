import { expect, it, vi } from "vitest";
import {
  runStateMigrations,
  type StateMigrationContext,
  type StateMigrationsState,
} from "./state-migrations.js";

it("records a successful migration even when a persisted log entry is malformed", () => {
  const repair = vi.fn(() => ({ changed: true }));
  const prior = {
    applied: [],
    log: [
      { id: "prior", ranAt: "2026-01-01T00:00:00.000Z", changed: false },
      null,
    ],
  } as unknown as StateMigrationsState;
  const context = { db: {} as StateMigrationContext["db"], storageRoot: "." };
  const options = {
    migrations: [
      {
        id: "repair",
        description: "Fixture repair",
        check: () => true,
        run: repair,
      },
    ],
    now: () => "2026-01-02T00:00:00.000Z",
  };
  const next = runStateMigrations(context, prior, options);
  expect(next.applied).toEqual(["repair"]);
  expect(next.log.map((entry) => entry.id)).toEqual(["prior", "repair"]);
  expect(runStateMigrations(context, next, options)).toEqual(next);
  expect(repair).toHaveBeenCalledTimes(1);
});
