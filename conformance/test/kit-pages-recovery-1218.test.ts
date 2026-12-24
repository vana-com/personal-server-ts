// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// A lifecycle recovery request opens the Account app's recovery review (`pdpp-recovery`), not the data-access review.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const pages = JSON.parse(readFileSync(new URL("../v3/parts/pages.json", import.meta.url), "utf8")) as {
  pages: { task: string; commands: unknown[][] }[];
};

test("the show task also recognises the recovery review, so a recovery request's owner review is read", () => {
  const show = pages.pages.find(({ task }) => task === "show");
  const wait = show?.commands.find(([command]) => command === "wait");
  assert.match(String(wait?.[2]), /data-testid="pdpp-recovery"/u);
  assert.match(String(wait?.[2]), /data-testid="pdpp-consent-review"/u);
});

test("source refusal is observable and cannot supply a generic approval or exit", () => {
  const task = (name: string) => pages.pages.find(({ task }) => task === name)?.commands ?? [];
  assert.match(String(task("show").find(([command]) => command === "wait")?.[2]), /data-testid="pdpp-source-refusal"/u);
  const exit = '[data-testid="pdpp-source-refusal"] [data-testid="pdpp-return-to-app"]';
  const selectors = (name: string) => task(name).flatMap(([command, , selector]) =>
    command === "click" ? String(selector).split(",").map((part) => part.trim()) : []);
  assert.ok(selectors("deny").includes(exit));
  assert.ok(!selectors("deny").includes('[data-testid="pdpp-return-to-app"]'));
  assert.ok(!selectors("approve").includes(exit));
});

test("temporal explanation capture selects the Account notice paragraph itself", () => {
  const capture = pages.pages.flatMap(({ commands }) => commands).find(([command, label]) =>
    command === "capture" && label === "timeExplanation");
  const selector = String(capture?.[2]);
  assert.match(selector, /p\[data-testid\^="pdpp-stream-time-notice-"\]/u);
  assert.doesNotMatch(selector, /pdpp-stream-time-notice-"\] > p/u);
});
