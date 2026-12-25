import assert from "node:assert/strict";
import { it } from "vitest";
import {
  runStateMigrations,
  type StateMigrationContext,
} from "./state-migrations.js";

it("keeps a successful migration applied and continues past a throwing logger", () => {
  const ran: string[] = [];
  const ctx: StateMigrationContext = {
    db: {} as StateMigrationContext["db"],
    storageRoot: "/synthetic-migration-fixture",
    logger: {
      info() {
        throw new Error("diagnostics sink unavailable");
      },
      warn() {
        throw new Error("diagnostics sink unavailable");
      },
    },
  };
  const state = runStateMigrations(ctx, undefined, {
    migrations: [
      {
        id: "success",
        description: "success",
        check: () => true,
        run: () => {
          ran.push("success");
          return { changed: true };
        },
      },
      {
        id: "failure",
        description: "failure",
        check: () => true,
        run: () => {
          ran.push("failure");
          throw new Error("repair failed");
        },
      },
      {
        id: "next",
        description: "next",
        check: () => true,
        run: () => {
          ran.push("next");
          return { changed: true };
        },
      },
    ],
  });
  assert.deepEqual(ran, ["success", "failure", "next"]);
  assert.deepEqual(state.applied, ["success", "next"]);
  assert.deepEqual(
    state.log.map((entry) => entry.id),
    ["success", "next"],
  );
});
