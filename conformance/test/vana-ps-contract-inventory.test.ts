// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { captureContractInventory } from "../src/vana-ps-contract-inventory.ts";

// Imaginary two-contract deployment, not a snapshot of Personal Server or an owner review.
const approvalExample: unknown = JSON.parse(readFileSync(
  new URL("./fixtures/imaginary-contract-inventory.json", import.meta.url), "utf8"
));
const asDescriptor = {
  "version": "0.2",
  "contract": "https://fixture.invalid/imaginary-detail",
  "compatibleWithCore01": false,
  "role": "authorization_server",
  "selector": "authorization_details.type",
  "token_endpoint": "https://fixture.invalid/token",
  "capabilities": {
    "zeta": false,
    "alpha": [
      "imaginary",
      1
    ]
  }
};
const rsDescriptor = {
  "role": "resource_server",
  "selector": "PDPP-Version",
  "version": "0.1",
  "contract": "0.1",
  "compatibleWithCore01": true,
  "pdpp_core_query_base": "/fixture/v1"
};
const asDigest = "453c912a8e32c3902b4d7deb58b870c7ef42eadbb5b67e00136fd9ae12b3e74d";
const rsDigest = "dcd58d2ec4ea90061ec0a329658c4e103b33df0217129ef264ec6f71ae8a029f";
const releaseDigest = "f4b73dad7824d9161224aef73ad63c03e2ef99ea2d9cb1ad75b2da3918b76185";
const entry = (
  descriptor: typeof asDescriptor | typeof rsDescriptor,
  digest: string,
) => ({
  contract: descriptor.contract,
  version: descriptor.version,
  compatibleWithCore01: descriptor.compatibleWithCore01,
  descriptor,
  digest,
});
const asRow = entry(asDescriptor, asDigest);
const rsRow = entry(rsDescriptor, rsDigest);
const documentWith = (...rows: unknown[]) => ({ pdpp_served_contracts: rows });
const inputs = {
  buildDigest: "b".repeat(64),
  observationId: "fictional-observation",
  authorizationServer: documentWith(asRow),
  resourceServer: documentWith(rsRow),
  ownerApprovedInventory: approvalExample,
};

test("binds both supplied roles to the independent two-row approval without inventing routing", () => {
  const reordered = { ...asDescriptor, capabilities: { alpha: ["imaginary", 1], zeta: false } };
  const receipt = captureContractInventory({
    ...inputs,
    authorizationServer: documentWith(asRow, entry(reordered, asDigest)),
  });
  assert.ok(receipt);
  assert.equal(receipt.inventoryComplete, true);
  assert.equal(receipt.releaseDigest, releaseDigest);
  assert.equal(receipt.approved.inventoryComplete, true);
  assert.equal(receipt.provenance, "independently-observed-release");
  assert.equal(receipt.approved.provenance, "release-owner-approved-inventory");
  assert.notEqual(receipt.observationId, receipt.approved.approvalId);
  assert.deepEqual(receipt.served, [
    { digest: asDigest, version: "0.2", compatibleWithCore01: false },
    { digest: rsDigest, version: "0.1", compatibleWithCore01: true },
  ]);
  assert.deepEqual(receipt.approved.routes, [{
    requestAlias: "imaginary-unsupported", requestedVersion: "9.9", originalContractDigest: null,
  }]);
  assert.equal(Object.hasOwn(receipt, "routing"), false);
  assert.equal(JSON.stringify(receipt).includes("fixture.invalid"), false);
});

test("returns no receipt for missing observations, missing approval, or an unrelated release", () => {
  for (const overrides of [
    { authorizationServer: undefined },
    { resourceServer: undefined },
    { resourceServer: documentWith() },
    { ownerApprovedInventory: undefined },
    { ownerApprovedInventory: { releaseDigest, inventoryComplete: true } },
    { observationId: "fixture-only-approval" },
    { buildDigest: "c".repeat(64) },
  ]) {
    assert.equal(captureContractInventory({ ...inputs, ...overrides }), undefined);
  }
});

test("fails closed on an inconsistent descriptor or served projection", () => {
  for (const row of [
    { ...asRow, digest: "d".repeat(64) },
    { ...asRow, compatibleWithCore01: true },
    { ...asRow, descriptor: { ...asDescriptor, token_endpoint: "https://fixture.invalid/other" } },
    rsRow,
  ]) {
    assert.equal(captureContractInventory({ ...inputs, authorizationServer: documentWith(row) }), undefined);
  }
});

test("does not select a convenient pair from a larger inventory or from an ambiguous selector", () => {
  // This supplemental descriptor is already in canonical key order; the fixture hashes its literal shape.
  const additional = {
    compatibleWithCore01: true,
    contract: "https://fixture.invalid/other-detail",
    role: "authorization_server",
    selector: "authorization_details.type",
    version: "0.1",
  };
  const extra = (descriptor: typeof additional) => ({
    ...descriptor, descriptor, digest: createHash("sha256").update(JSON.stringify(descriptor)).digest("hex"),
  });
  for (const row of [extra(additional), extra({ ...additional, contract: asRow.contract })]) {
    assert.equal(captureContractInventory({ ...inputs, authorizationServer: documentWith(asRow, row) }), undefined);
  }
});
