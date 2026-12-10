// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The declared database-only restore for the launcher's disposable Personal Server.
//
// The product's durability statement lists, among the paths its mechanism detects, "Restoring pdpp-auth.db alone
// from an older file copy or backup, while the anchor file stays current" (docs/pdpp-durability-statement.md, "Paths
// the mechanism detects"). The check runs when the store opens, so a restore is a stop, a file copy and a start.
//
// snapshot: stop the server, copy pdpp-auth.db to a run-scoped backup, start the server.
// restore:  stop the server, copy that backup over the live pdpp-auth.db, start the server. The anchor file
//           (pdpp-auth.db.history-anchor.json, packages/core/src/pdpp/store.ts:38) is neither read for a decision
//           nor touched. Nothing is edited, no clock moves and nothing is held at an internal step.
// Each step records sha256 digests of whole files, when the server stopped and when it answered again, and the
// server's own answer to the owner's history read after the start (the boot answer).

import { createHash } from "node:crypto";
import { copyFile, mkdir, readFile, rm } from "node:fs/promises";
import { join } from "node:path";
import type { DatabaseOnlyRestore, DatabaseOnlyStep, PdppResponse } from "@pdpp/conformance-suite";

const STORE_FILE = "pdpp-auth.db";
const ANCHOR_FILE = `${STORE_FILE}.history-anchor.json`;
const SIDECARS = [`${STORE_FILE}-wal`, `${STORE_FILE}-shm`] as const;

export const DATABASE_ONLY_DECLARED_BY =
  "docs/pdpp-durability-statement.md, \"Paths the mechanism detects\": restoring pdpp-auth.db alone from an older file copy while the anchor file stays current";

interface StoppableProcess {
  restart(whileStopped?: (stateDir: string) => Promise<void>): Promise<void>;
}

export interface DatabaseOnlyDeps {
  readonly ownerGet: (path: string) => Promise<PdppResponse>;
  readonly ownerPost: (path: string, body: Readonly<Record<string, unknown>>) => Promise<PdppResponse>;
  readonly process: StoppableProcess;
}

const sha256 = async (path: string): Promise<string> => {
  try {
    return createHash("sha256").update(await readFile(path)).digest("hex");
  } catch {
    return "absent";
  }
};

/** The backup sits next to the data directory, never inside it. */
const backupFile = (stateDir: string): string => join(`${stateDir}.db-only-backup`, STORE_FILE);

export function vanaDatabaseOnlyRestore(deps: DatabaseOnlyDeps): DatabaseOnlyRestore {
  const history = () => deps.ownerGet("/pdpp/v1/owner/lifecycle/history");
  let backupDigest: string | undefined;
  let backupTaken = false;

  const step = async (
    action: DatabaseOnlyStep["action"],
    whileStopped: (stateDir: string) => Promise<Record<string, string>>
  ): Promise<DatabaseOnlyStep> => {
    let stoppedAt = 0;
    let digests: Record<string, string> = {};
    await deps.process.restart(async (stateDir) => {
      stoppedAt = Date.now();
      digests = await whileStopped(stateDir);
    });
    const startedAt = Date.now();
    return { action, bootAnswer: await history(), digests, startedAt, stoppedAt };
  };

  const sidecars = async (stateDir: string): Promise<Record<string, string>> =>
    Object.fromEntries(await Promise.all(SIDECARS.map(async (name) => [name, await sha256(join(stateDir, name))])));

  return {
    name: "database-only",
    declaredBy: DATABASE_ONLY_DECLARED_BY,
    history,
    reestablish: () => deps.ownerPost("/pdpp/v1/owner/lifecycle/reestablish", { disposition: "keep" }),
    snapshot: () =>
      step("snapshot", async (stateDir) => {
        const live = join(stateDir, STORE_FILE);
        const target = backupFile(stateDir);
        await rm(join(`${stateDir}.db-only-backup`), { recursive: true, force: true });
        await mkdir(`${stateDir}.db-only-backup`, { recursive: true });
        await copyFile(live, target);
        backupDigest = await sha256(target);
        backupTaken = true;
        return {
          liveDatabase: await sha256(live),
          backup: backupDigest,
          anchor: await sha256(join(stateDir, ANCHOR_FILE)),
          ...(await sidecars(stateDir)),
        };
      }),
    restore: () =>
      step("restore", async (stateDir) => {
        if (!backupTaken) throw new Error("No database-only snapshot was taken from this disposable server");
        const live = join(stateDir, STORE_FILE);
        const anchor = join(stateDir, ANCHOR_FILE);
        const before = await sha256(live);
        const anchorBefore = await sha256(anchor);
        const sidecarsBefore = await sidecars(stateDir);
        await copyFile(backupFile(stateDir), live);
        return {
          liveDatabaseBefore: before,
          backup: backupDigest ?? "absent",
          liveDatabaseAfter: await sha256(live),
          anchorBefore,
          anchorAfter: await sha256(anchor),
          ...Object.fromEntries(Object.entries(sidecarsBefore).map(([name, digest]) => [`${name}Before`, digest])),
        };
      }),
  };
}
