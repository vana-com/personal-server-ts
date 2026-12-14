// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The release's contract inventory (Core 8.L2498c, 8.17-9) is captured only on the disposable server, so the case that
// judges it must run there; the lookup-order receipts are captured on either server because those cases are receipt-only.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { vanaDisposableTarget } from "../src/vana-ps-disposable.ts";

test("the version-selection case runs on the disposable server", () => {
  const target = vanaDisposableTarget({
    bootPath: "boot",
    configPath: "config",
    env: {},
    operatorToken: "op",
    create: () => {
      throw new Error("not opened here");
    },
  });
  assert.equal(target.matches("RS-11a/version-selection-and-rejection"), true);
});

test("the lookup-order captures do not wait for a disposable server", () => {
  const source = readFileSync(new URL("../src/vana-ps-resources.ts", import.meta.url), "utf8");
  const guard = source.slice(source.indexOf("const captureReceipts"), source.indexOf("captureFirstLookupOrder({"));
  assert.doesNotMatch(guard, /config\.disposable/u);
  const guardAt = source.indexOf("if (!config.disposable) return;");
  assert.ok(guardAt > source.indexOf("captureFieldLookupOrder({"));
  assert.ok(guardAt < source.indexOf("captureContractInventory({"));
});
