// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The kit's `disclosure` block says where Account's final review keeps its held-data statements and which wording states
// which facet. The wording below is the Personal Server's own (packages/core/src/pdpp/review.ts, as Account renders it).

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const pages = JSON.parse(
  readFileSync(new URL("../v3/parts/pages.json", import.meta.url), "utf8"),
) as {
  pages: { task: string; commands: string[][] }[];
  disclosure: { regions: string[]; facets: Record<string, string[]> };
};

const HELD = [
  "After this access ends, the app may keep using the data it received for the approved purpose, unless you ask for deletion.",
  "The app may keep each record for at most 30 days after it first received it, then must delete it.",
  "You can ask for deletion at any time while the app may hold the data.",
  "The app learns of a deletion request you make here only when it next gets an answer from your server. While it runs, it tries at least once a day.",
  "A try is not an answer, and there is no maximum delay.",
  "An app that is not running does not check. It learns of a deletion request only when it next runs and checks.",
  "If your server stops answering for good, the app may keep using the data for the approved purpose until its retention limit.",
  "A deletion covers all data the app received through this access, its derivatives, and copies held by parties acting for the app and in backups.",
  "If the app offers deletion, deleting inside it binds the app at once.",
];
// Read from the product, so a changed sentence fails here and not in the next full run.
const PRODUCT = readFileSync(
  new URL(
    "../../packages/core/src/pdpp/held-data-statements.ts",
    import.meta.url,
  ),
  "utf8",
);
const ONWARD = /onward_disclosure:\s*"([^"]+)"/u.exec(PRODUCT)?.[1] ?? "";

test("every region the kit reads is one the show task captures", () => {
  const show = pages.pages.find(({ task }) => task === "show");
  const captured = new Set(
    (show?.commands ?? [])
      .filter(([action]) => action === "capture")
      .map(([, region]) => region),
  );
  for (const region of pages.disclosure.regions)
    assert.ok(captured.has(region), region);
});

test("each held-data sentence the Personal Server writes is tagged with the facet it states", () => {
  const tagged = [
    ...HELD,
    ONWARD.split(". ")[0] + ".",
    ONWARD.split(". ")[1] ?? "",
  ].map(
    (text) =>
      Object.entries(pages.disclosure.facets).find(([, sources]) =>
        sources.some((source) => new RegExp(source, "iu").test(text)),
      )?.[0],
  );
  assert.deepEqual(tagged, [
    "keep-use-for-purpose",
    "retention-limit-bounds",
    "deletion-any-time",
    "learns-on-answer",
    "attempt-not-answer",
    "not-running-does-not-check",
    "outage-keeps-indefinitely",
    "erasure-scope",
    "offered-deletion-instruction",
    "independent-recipient-restriction",
    "processor-acting-for-client",
  ]);
});

// Account shows a one-line summary beside each full statement and names both alike: the statement is what Core asks about.
test("the durability and pending statements are read whole, never the one-line summary beside them", () => {
  const captures = pages.pages
    .flatMap(({ commands }) => commands)
    .filter(([action]) => action === "capture");
  for (const region of ["durability", "pending"]) {
    const selector = captures.find(([, name]) => name === region)?.[2] ?? "";
    assert.match(
      selector,
      /:not\(\[data-testid\^="pdpp-grants-(durability|history)-summary-"\]\)/u,
      region,
    );
  }
});

test("the review of a replaced access is read from the server's own narrowing view", () => {
  const { routes } = JSON.parse(
    readFileSync(
      new URL("../v3/parts/owner-views.json", import.meta.url),
      "utf8",
    ),
  ) as {
    routes: Record<string, { url: string }>;
  };
  assert.match(
    routes.ownerNarrowOffer?.url ?? "",
    /action=narrowing&grant_id=\{grantId\}$/u,
  );
  assert.match(
    PRODUCT,
    /Delete: the app must delete its copy of the data from the old access\./u,
  );
  assert.match(
    PRODUCT,
    /Keep: after the old access ends, the app keeps its existing copy/u,
  );
});
