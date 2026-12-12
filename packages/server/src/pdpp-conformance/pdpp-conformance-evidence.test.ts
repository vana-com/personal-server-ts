/**
 * Always on: the recorded PDPP Core suite runs under
 * `docs/pdpp-core-conformance/` are what they claim to be.
 *
 * It checks the published files, their digests and the case counts against
 * the shareable report. It asserts no conformance verdict.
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
const HISTORICAL_SUITE = "b9bd815ff70dac5ac5b1d35c7abc18bcbe823613";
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

    it("counts each case in the shareable report once", () => {
      const report = JSON.parse(read("report.json").toString("utf8"));
      expect(report.disclosure).toBe("shareable");
      const reportCases: { caseId: string; outcome: string }[] = [
        ...report.requirements.flatMap(
          (requirement: { cases: unknown[] }) => requirement.cases,
        ),
        ...report.clauseCases,
      ];
      const outcomes = new Map<string, string>();
      for (const { caseId, outcome } of reportCases) {
        const previous = outcomes.get(caseId);
        if (previous !== undefined) expect(previous, caseId).toBe(outcome);
        outcomes.set(caseId, outcome);
      }
      const evidenceCases: { case: string; outcome: string }[] = evidence.cases;
      expect(evidenceCases).toHaveLength(outcomes.size);
      expect(evidence.private_case_count).toBe(outcomes.size);
      expect(new Map(evidenceCases.map((c) => [c.case, c.outcome]))).toEqual(
        outcomes,
      );
      const counts: Record<string, number> = {};
      for (const outcome of outcomes.values()) {
        counts[outcome] = (counts[outcome] ?? 0) + 1;
      }
      expect(evidence.case_outcomes).toEqual(counts);
    });

    it("holds no address, grant id, token or key", () => {
      for (const name of ALLOWED) {
        const text = read(name).toString("utf8");
        expect(text, name).not.toMatch(/127\.0\.0\.1|localhost:\d/);
        expect(text, name).not.toMatch(/grt_[0-9a-f]{8}/);
        expect(text, name).not.toMatch(/pdpp_(at|rt)_|pdpp-suite-operator/);
        expect(text, name).not.toMatch(/0x[0-9a-fA-F]{40}/);
        expect(text, name).not.toMatch(/\/(home|tmp)\//);
        expect(text, name).not.toMatch(/-----BEGIN .*PRIVATE KEY-----/);
      }
      if (evidence.suite_commit !== HISTORICAL_SUITE) {
        expect(evidence).not.toHaveProperty("incomplete_reasons");
      }
    });

    it("binds the product, adapter and suite identities to the public files", () => {
      const deployment = JSON.parse(
        read("deployment-manifest.json").toString("utf8"),
      );
      const fixture = JSON.parse(
        read("adapter-fixture-manifest.json").toString("utf8"),
      );
      const report = JSON.parse(read("report.json").toString("utf8"));
      expect(deployment.commit).toBe(evidence.target_commit);
      expect(report.target.reviewIdentity).toEqual({
        deploymentSha256: evidence.deployment_manifest_sha256,
        adapterFixtureSha256: evidence.adapter_fixture_manifest_sha256,
      });
      expect(report.suite).toEqual(evidence.suite);
      if (evidence.product_commit === undefined) return;
      expect(evidence.product_commit).toBe(deployment.commit);
      expect(evidence.adapter_source_sha256).toBe(
        fixture.adapter_source_sha256,
      );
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
