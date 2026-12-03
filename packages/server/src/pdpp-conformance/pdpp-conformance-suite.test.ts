/**
 * Opt-in: drive the upstream PDPP Core conformance suite against this server
 * over a real loopback socket.
 *
 * Skipped unless PDPP_CONFORMANCE_SUITE_DIR names a conformance-suite checkout
 * and Node is 24 or newer (the suite's requirement). It asserts that the run
 * completed and produced consistent, shareable evidence. It does NOT assert a
 * conformance verdict: the suite's own exit code is recorded in evidence.json
 * (0 complete, 1 failure observed, 2 incomplete) and read by a human.
 */
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";

import { readApprovalDecision } from "./vana-suite-adapter.harness.js";

describe("Personal Server approval observations", () => {
  class PreconditionFailed extends Error {}

  it("recognizes the server's stale review decision", async () => {
    await expect(
      readApprovalDecision(
        Response.json({ error: "stale_review" }, { status: 409 }),
        PreconditionFailed,
      ),
    ).resolves.toBeNull();
  });
  it.each([
    [503, "stale_review"],
    [409, "unrelated_error"],
    [401, "unauthorized"],
  ] as const)("leaves HTTP %i %s unverified", async (status, error) => {
    await expect(
      readApprovalDecision(
        Response.json({ error }, { status }),
        PreconditionFailed,
      ),
    ).rejects.toBeInstanceOf(PreconditionFailed);
  });
  it("leaves an unreadable approval unverified", async () => {
    await expect(
      readApprovalDecision(
        new Response("service unavailable", { status: 409 }),
        PreconditionFailed,
      ),
    ).rejects.toBeInstanceOf(PreconditionFailed);
  });
  it("leaves a successful response without a grant unverified", async () => {
    await expect(
      readApprovalDecision(Response.json({}), PreconditionFailed),
    ).rejects.toBeInstanceOf(PreconditionFailed);
  });
  it("reads the redirect and grant from an approved decision", async () => {
    const decision = {
      redirect_uri: "https://app.example/callback",
      grant_id: "synthetic-grant",
    };
    await expect(
      readApprovalDecision(Response.json(decision), PreconditionFailed),
    ).resolves.toEqual(decision);
  });
});

const suiteDir = process.env.PDPP_CONFORMANCE_SUITE_DIR;
const enabled =
  Boolean(suiteDir) && Number(process.versions.node.split(".")[0]) >= 24;
const root = resolve(dirname(fileURLToPath(import.meta.url)), "../../../..");
const scratch = enabled
  ? mkdtempSync(join(homedir(), ".tmp", "pdpp-suite-test-"))
  : "";

afterAll(() => {
  if (scratch) rmSync(scratch, { recursive: true, force: true });
});

it("refuses evidence when Git cannot verify the suite checkout", () => {
  const notACheckout = mkdtempSync(join(homedir(), ".tmp", "pdpp-git-check-"));
  const out = join(notACheckout, "out");
  try {
    const run = spawnSync(
      process.execPath,
      [join(root, "scripts/run-pdpp-conformance-suite.mjs"), "--out", out],
      {
        env: { ...process.env, PDPP_CONFORMANCE_SUITE_DIR: notACheckout },
        encoding: "utf8",
        timeout: 10_000,
      },
    );
    expect(run.status).toBe(64);
    expect(run.stderr).toContain("Could not verify Git checkout");
    expect(readdirSync(out)).toEqual([]);
  } finally {
    rmSync(notACheckout, { recursive: true, force: true });
  }
});

describe.skipIf(!enabled)("PDPP Core suite over loopback", () => {
  it("runs the real CLI and writes consistent shareable evidence", () => {
    const out = join(scratch, "out");
    const run = spawnSync(
      process.execPath,
      [
        join(root, "scripts/run-pdpp-conformance-suite.mjs"),
        "--out",
        out,
        "--allow-dirty",
      ],
      { env: process.env, encoding: "utf8", timeout: 170_000 },
    );
    expect([0, 1, 2]).toContain(run.status);

    const evidence = JSON.parse(
      readFileSync(join(out, "evidence.json"), "utf8"),
    );
    expect(evidence.suite_exit_code).toBe(run.status);
    expect(evidence.roles_claimed).toEqual([
      "resource-server",
      "authorization-server",
    ]);
    expect(evidence.pinned).toBe(false);

    const total = Object.values(
      evidence.case_outcomes as Record<string, number>,
    ).reduce((a, b) => a + b, 0);
    expect(total).toBe(evidence.cases.length);
    expect(total).toBeGreaterThan(0);
    // Every case the suite ran is in the evidence, including clause-only cases.
    expect(evidence.private_case_count).toBe(total);

    // The shareable report carries digests of the target, never its address or
    // credentials. The suite also writes private diagnostics, which this
    // repository never publishes.
    const report = readFileSync(join(out, "report.json"), "utf8");
    expect(report).not.toMatch(/127\.0\.0\.1/);
    expect(report).not.toMatch(/grt_[0-9a-f]{8}/);
    expect(report).not.toMatch(/0x[0-9a-fA-F]{40}/);
  }, 180_000);
});
