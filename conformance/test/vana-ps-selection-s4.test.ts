// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { SELECTION_FIXTURE as FIXTURE } from "@pdpp/conformance-suite";
import type { SelectionFixture } from "@pdpp/conformance-suite";
import { vanaSeedDeclaration } from "../src/vana-ps-seed-fixtures.ts";
import { VANA_PROJECTION_MEANING_STREAM, withMinimumRefusal } from "../src/vana-ps-selection-s4.ts";

const refusal = (body: unknown, redirect = false) =>
  ({
    clientId: "client",
    instanceId: "inst_private",
    submit: async () => {
      // The probe chooses through `chooseRouted`, the routed choice; the mock answers it the same way.
      const choose = async () => ({
        review: {
          shown: {},
          approve: async () => ({ outcome: { status: redirect ? 302 : 403, ...(body === undefined ? {} : { body }) } }),
        },
      });
      return { outcome: { status: 201 }, choose, chooseRouted: choose };
    },
  }) as unknown as SelectionFixture;

test("the minimum refusal reads the OAuth description from the refusal body and names four distinct private ids", async () => {
  const wrapped = await withMinimumRefusal(async () => refusal({ error: "access_denied", error_description: "no" }), {
    sourceId: "https://example.invalid/source/spotify",
  })();
  const probe = wrapped?.minimumRefusal;
  assert.ok(probe);
  assert.equal(new Set(Object.values(probe.unapproved)).size, 4);
  assert.equal(probe.unapproved.field, FIXTURE.outside);
  assert.deepEqual((await probe.capture())?.descriptions, ["no"]);
});

test("a refusal that carries no readable body is not read as an empty list of descriptions", async () => {
  const wrapped = await withMinimumRefusal(async () => refusal(undefined, true), { sourceId: "s" })();
  assert.equal(await wrapped?.minimumRefusal?.capture(), null);
});

test("the seed source declares the priced stream with the amount's dependence on its unit", () => {
  const streams = (vanaSeedDeclaration().streams as { name: string; display: { fields: Record<string, { meaning: string }> } }[]);
  const priced = streams.find(({ name }) => name === VANA_PROJECTION_MEANING_STREAM);
  assert.match(priced?.display.fields.amount?.meaning ?? "", /unit/u);
});
