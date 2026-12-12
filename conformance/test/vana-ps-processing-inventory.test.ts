// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { ALL_CASES, SPEC_SOURCE, SUITE } from "@pdpp/conformance-suite";
import { buildReport } from "@pdpp/conformance-suite/report";
import { SUPPORTED_PROCESSING_PERMISSIONS } from "../../packages/core/src/pdpp/public-validation.ts";
import { VanaPsAdapter } from "../src/vana-ps-adapter.ts";
import { VANA_PROCESSING_SUPPORT } from "../src/vana-ps-processing-inventory.ts";

const packages = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "packages");
const PROCESSING = "The deployment supports a registered processing profile.";
const C7 = ["C7.each-supported-profile", "C7.owner-stop-time"] as const;
const AS = "authorization-server";

// The JavaScript and TypeScript files under <entry>/src for every entry of packages/ (dot, node_modules and dist
// entries of packages/ included). Inside each src/, entries named node_modules or dist, or starting with ".", are
// skipped at any depth, as are files named *.test.<ext> for a lower-case js/ts extension. Other test files
// (*.spec.ts, __tests__/, test-utils.ts) are walked too. Not walked: files outside a src/ folder, entries of packages/
// without one, and extensions in upper case. The checks below match plain text, so an identifier spelled with
// unicode escapes is not seen.
function sourceFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (name === "node_modules" || name === "dist" || name.startsWith(".")) return [];
    if (statSync(path).isDirectory()) return sourceFiles(path);
    return /\.(c|m)?(t|j)sx?$/u.test(name) && !/\.test\.(c|m)?(t|j)sx?$/u.test(name) ? [path] : [];
  });
}

const productSources = () =>
  readdirSync(packages)
    .map((name) => join(packages, name, "src"))
    .filter((dir) => statSync(dir, { throwIfNoEntry: false })?.isDirectory())
    .flatMap((dir) => sourceFiles(dir));

test("the declared inventory is what the product's own source says: no processing permission", () => {
  assert.deepEqual(VANA_PROCESSING_SUPPORT.profiles, []);
  const validation = readFileSync(join(packages, "core/src/pdpp/public-validation.ts"), "utf8");
  assert.match(validation, /export const SUPPORTED_PROCESSING_PERMISSIONS: readonly string\[\] = \[\];/u);
  const auth = readFileSync(join(packages, "core/src/pdpp-http/pdpp-auth.ts"), "utf8");
  assert.match(auth, /pdpp_processing_permissions_supported: \[\s*\.\.\.SUPPORTED_PROCESSING_PERMISSIONS,\s*\]/u);
  // Any other source file that names processing_permissions could issue processing authority: the inventory must be
  // re-read when one appears. The walk is sourceFiles above, with its skips.
  const naming = productSources()
    .filter((path) => readFileSync(path, "utf8").includes("processing_permissions"))
    .map((path) => path.slice(packages.length + 1))
    .sort();
  assert.deepEqual(naming, [
    "core/src/pdpp-http/pdpp-auth.ts",
    "core/src/pdpp/public-validation.ts",
    "core/src/pdpp/types.ts",
  ]);
  // The owner-statement input for processing permissions stays empty: in the same walk, the only lines that name it are
  // its own declaration and the reads of it, in held-data-statements.ts. Any walked line that contains the name fails
  // the check: a property, shorthand, assignment, computed key, quoted key in parsed text, or a spread of a named object
  // built with it. It misses an input whose name is not spelled in the walked text, such as one built or parsed outside
  // the walk.
  const mentions = productSources()
    .flatMap((path) =>
      readFileSync(path, "utf8")
        .split("\n")
        .filter((line) => line.includes("processingPermissions"))
        .map((line) => `${path.slice(packages.length + 1)}: ${line.trim()}`),
    );
  assert.deepEqual(mentions, [
    "core/src/pdpp/held-data-statements.ts: processingPermissions?: readonly string[];",
    "core/src/pdpp/held-data-statements.ts: const processing = (input.processingPermissions ?? []).length > 0;",
    "core/src/pdpp/held-data-statements.ts: const processing = (input.processingPermissions ?? []).length > 0;",
    "core/src/pdpp/held-data-statements.ts: const processing = (input.processingPermissions ?? []).length > 0;",
  ]);
});

test("the adapter hands the suite that inventory", () => {
  const adapter = new VanaPsAdapter({ baseUrl: "https://ps.invalid", clientId: "c", streams: [] } as never);
  assert.equal(adapter.processingSupport, VANA_PROCESSING_SUPPORT);
});

test("C7 rows read the empty inventory: pending without a review, Not applicable on a reviewed finding and the served advertisement", (t) => {
  const directory = mkdtempSync(join(tmpdir(), "vana-c7-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const artifact = "inventory-review.txt";
  writeFileSync(join(directory, artifact), "synthetic");
  const target = {
    id: "vana-ps",
    version: "revision",
    baseUrl: "https://ps.invalid",
    roles: [AS, "resource-server"] as const,
    reviewIdentity: {
      deploymentSha256: createHash("sha256").update("deployment").digest("hex"),
      adapterFixtureSha256: createHash("sha256").update("adapter").digest("hex"),
    },
  };
  // The advertisement the metadata route serves: pdpp-auth.ts spreads SUPPORTED_PROCESSING_PERMISSIONS into
  // pdpp_processing_permissions_supported (asserted in the first test), so the report sees the product's own list.
  const served = { observed: true, permissions: [...SUPPORTED_PROCESSING_PERMISSIONS] } as const;
  const build = (packets: readonly unknown[], advertisement: typeof served | null = served) =>
    buildReport({
      suite: { ...SUITE, revision: "a".repeat(40), dirty: false },
      target,
      run: { startedAt: "", finishedAt: "", timestampsFixed: true },
      cases: [],
      registeredCases: ALL_CASES,
      processingSupport: VANA_PROCESSING_SUPPORT,
      ...(advertisement && { processingAdvertisement: advertisement }),
      reviewEvidence: { directory, packets },
    });
  const row = (report: ReturnType<typeof build>, id: string) => {
    const found = report.section9Scenarios.flatMap(({ assertions }) => assertions).find((a) => a.id === id);
    assert.ok(found, id);
    return found;
  };

  const unreviewed = build([]);
  assert.deepEqual(unreviewed.processingProfileClaim, {
    status: "declared",
    sourceSha256: createHash("sha256").update(VANA_PROCESSING_SUPPORT.source).digest("hex"),
    profiles: [],
  });
  for (const id of C7) {
    assert.deepEqual(row(unreviewed, id).evidenceByRole, [{ role: AS, outcome: "pending" }], id);
    assert.deepEqual(row(unreviewed, id).sourcedAbsence, { source: VANA_PROCESSING_SUPPORT.source }, id);
  }

  // The suite's design: an empty inventory resolves a procedure only with a reviewer's Not applicable finding and the
  // observed advertisement agreeing that no processing permission is offered.
  const finding = {
    target,
    specSha256: SPEC_SOURCE.sha256,
    suiteSha256: unreviewed.suite.sha256,
    reviewedOn: "2026-12-12",
    reviewedBy: "synthetic",
    claim: "synthetic",
    evidenceFiles: [
      { path: artifact, description: "synthetic", sha256: createHash("sha256").update("synthetic").digest("hex") },
    ],
    outcome: "not-applicable",
    absence: { condition: PROCESSING, source: VANA_PROCESSING_SUPPORT.source },
  };
  const reviewed = build(C7.map((procedureId) => ({ ...finding, procedureId, role: AS })));
  for (const id of C7) {
    assert.equal(row(reviewed, id).verdict, "not-applicable", id);
    assert.deepEqual(row(reviewed, id).evidenceByRole, [{ role: AS, outcome: "not-applicable" }], id);
  }
  // Without the observed advertisement the inventory is a declaration alone, and the finding cannot waive C7.
  const unobserved = build(
    C7.map((procedureId) => ({ ...finding, procedureId, role: AS })),
    null,
  );
  for (const id of C7) {
    assert.deepEqual(row(unobserved, id).evidenceByRole, [{ role: AS, outcome: "pending" }], id);
  }
});
