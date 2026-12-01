/**
 * Always on: the recorded PDPP Core suite runs under
 * `docs/pdpp-core-conformance/` are what they claim to be.
 *
 * It reads only committed files. It checks that each run directory holds the
 * four allowlisted artifacts, that the digests `evidence.json` states match
 * the bytes beside it, that the case counts add up, that no address, grant id,
 * token or key appears, and that a run records its product commit, adapter
 * commit and suite pin separately. It asserts no conformance verdict.
 */
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const recordsDir = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "../../../../docs/pdpp-core-conformance",
);
const ALLOWED = [
  "adapter-fixture-manifest.json",
  "deployment-manifest.json",
  "evidence.json",
  "report.json",
];
const sha256 = (bytes: Buffer) =>
  createHash("sha256").update(bytes).digest("hex");
const runs = readdirSync(recordsDir, { withFileTypes: true })
  .filter((entry) => entry.isDirectory())
  .map((entry) => entry.name)
  .sort();

describe("recorded PDPP Core suite runs", () => {
  it("has at least one recorded run", () => {
    expect(runs.length).toBeGreaterThan(0);
  });

  describe.each(runs)("%s", (run) => {
    const dir = join(recordsDir, run);
    const read = (name: string) => readFileSync(join(dir, name));
    const evidence = JSON.parse(read("evidence.json").toString("utf8"));

    it("holds only the allowlisted artifacts", () => {
      expect(readdirSync(dir).sort()).toEqual(ALLOWED);
    });

    it("states digests that match the bytes beside it", () => {
      expect(evidence.report_sha256).toBe(sha256(read("report.json")));
      expect(evidence.adapter_fixture_manifest_sha256).toBe(
        sha256(read("adapter-fixture-manifest.json")),
      );
      expect(evidence.deployment_manifest_sha256).toBe(
        sha256(read("deployment-manifest.json")),
      );
    });

    it("counts every case once", () => {
      const total = Object.values(
        evidence.case_outcomes as Record<string, number>,
      ).reduce((sum, count) => sum + count, 0);
      expect(total).toBe(evidence.cases.length);
      expect(total).toBe(evidence.private_case_count);
      const ids = evidence.cases.map((c: { case: string }) => c.case);
      expect(new Set(ids).size).toBe(ids.length);
    });

    it("holds no address, grant id, token or key", () => {
      for (const name of ALLOWED) {
        const text = read(name).toString("utf8");
        expect(text, name).not.toMatch(/127\.0\.0\.1|localhost:\d/);
        expect(text, name).not.toMatch(/grt_[0-9a-f]{8}/);
        expect(text, name).not.toMatch(/pdpp_(at|rt)_|pdpp-suite-operator/);
        expect(text, name).not.toMatch(/0x[0-9a-fA-F]{40}/);
      }
    });

    it("records product, adapter and suite separately when it names a product commit", () => {
      if (evidence.product_commit === undefined) return;
      expect(evidence.product_commit).toMatch(/^[0-9a-f]{40}$/);
      expect(evidence.adapter_commit).toMatch(/^[0-9a-f]{40}$/);
      expect(evidence.adapter_matches_commit).toBe(true);
      expect(evidence.adapter_source_sha256).toMatch(/^[0-9a-f]{64}$/);
      expect(evidence.runner_source_sha256).toMatch(/^[0-9a-f]{64}$/);
      expect(evidence.suite_commit).toMatch(/^[0-9a-f]{40}$/);
      expect(evidence.suite_commit_after).toBe(evidence.suite_commit);
      expect(evidence.suite_checkout_dirty).toBe(false);
      expect(evidence.pinned).toBe(true);
    });
  });
});
