// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { assetTraceOf } from "../src/vana-ps-page-read.ts";

const monogram = '<div data-slot="request-pairing-tile"><span>C</span></div><b data-testid="pdpp-requester-name">Fixture Reader</b>';
const withLogo =
  '<div data-slot="request-pairing-tile"><img src="https://logo.example/a.png"></div><b data-testid="pdpp-requester-name">Fixture Reader</b>';

test("an unverified requester's review reports the browser's requests and no icon when the page draws a monogram", () => {
  const trace = assetTraceOf(monogram, "unverified", ["https://account.example/pdpp/authorize"], true);
  assert.deepEqual(trace, {
    complete: true,
    logoPolicy: "denied",
    requestedUrls: ["https://account.example/pdpp/authorize"],
    visibleIconUrl: null,
  });
});

test("the icon the page draws is reported with the requests, and a quiet window that was not reached is incomplete", () => {
  const trace = assetTraceOf(withLogo, "unverified", ["https://logo.example/a.png"], false);
  assert.equal(trace?.visibleIconUrl, "https://logo.example/a.png");
  assert.deepEqual(trace?.requestedUrls, ["https://logo.example/a.png"]);
  assert.equal(trace?.complete, false);
});

test("a badge that names no logo branch reports no trace", () => {
  assert.equal(assetTraceOf(monogram, "approved-app", [], true), undefined);
  assert.equal(assetTraceOf(monogram, null, [], true), undefined);
});
