// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The launcher builds PERSONAL_SERVER_COMMIT and the report names subject.pins.product. If they differ, the report
// describes a server that was not the one under test.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const read = (path: string) =>
  readFileSync(new URL(path, import.meta.url), "utf8");

test("the report names the Personal Server commit that the launcher builds", () => {
  const built = /^PERSONAL_SERVER_COMMIT=(\S+)$/mu.exec(
    read("../suite.env"),
  )?.[1];
  const { subject } = JSON.parse(read("../v3/parameters.base.json")) as {
    subject: { pins: { product: string } };
  };
  assert.equal(built, subject.pins.product);
});
