// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The credential storage inspection reads a stopped server's data directory: a raw value anywhere is a retained
// token; digests of every credential with no raw value is digests-only; anything else concludes nothing.

import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { digestOf, inspectStoredCredentials } from "../src/vana-ps-token-storage.ts";

async function withDir(run: (dir: string) => Promise<void>) {
  const dir = await mkdtemp(join(tmpdir(), "pdpp-token-storage-test-"));
  try {
    await run(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

const TOKENS = ["pdpp_at_aaaaaaaaaaaaaaaa", "pdpp_rt_bbbbbbbbbbbbbbbb"];

test("digests of every credential and no raw value is digests-only", async () => {
  await withDir(async (dir) => {
    await writeFile(join(dir, "pdpp-auth.db"), `row:${digestOf(TOKENS[0]!)}\u0000row:${digestOf(TOKENS[1]!)}`);
    assert.deepEqual(await inspectStoredCredentials(dir, TOKENS), { inspected: 2, representation: "digests-only" });
  });
});

test("a raw value in any file, including a write-ahead log or a subdirectory, is a retained token", async () => {
  await withDir(async (dir) => {
    await writeFile(join(dir, "pdpp-auth.db"), `${digestOf(TOKENS[0]!)}${digestOf(TOKENS[1]!)}`);
    await mkdir(join(dir, "nested"));
    await writeFile(join(dir, "nested", "pdpp-auth.db-wal"), `x${TOKENS[1]}x`);
    assert.deepEqual(await inspectStoredCredentials(dir, TOKENS), { inspected: 2, representation: "raw-token-retained" });
  });
});

test("a credential found neither raw nor as a digest concludes nothing", async () => {
  await withDir(async (dir) => {
    await writeFile(join(dir, "pdpp-auth.db"), digestOf(TOKENS[0]!));
    assert.equal(await inspectStoredCredentials(dir, TOKENS), undefined);
  });
});

test("no credentials or no files concludes nothing", async () => {
  await withDir(async (dir) => {
    assert.equal(await inspectStoredCredentials(dir, TOKENS), undefined);
    await writeFile(join(dir, "pdpp-auth.db"), digestOf(TOKENS[0]!));
    assert.equal(await inspectStoredCredentials(dir, []), undefined);
  });
});
