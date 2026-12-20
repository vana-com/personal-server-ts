// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const json = (path: string) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));

test("alternate source declares a distinct related fixture bound to the actual expansion parent", () => {
  const { sourceAliases, seed: { foreign, foreignExpansion } } = json("../v3/parts/res.json");
  const declaration = json("../v3/server-declarations/conformance-seed.json");
  const expansion = { parent: "n2", stream: "folders", foreignKey: "note_id" } as const;
  const alternateSource = "https://fixture.invalid/owner-alternate-source";
  assert.equal(sourceAliases[alternateSource], declaration.source.id);
  assert.equal(foreign.stream, "seed_ref_targets");
  assert.notEqual(foreignExpansion.id, foreign.id);
  assert.equal(foreignExpansion.stream, expansion.stream);
  assert.equal(foreignExpansion.data[expansion.foreignKey], expansion.parent);
  const stream = declaration.streams.find((value: { name: string }) => value.name === foreignExpansion.stream);
  assert.deepEqual(stream?.primary_key, ["id"]);
  assert.equal(foreignExpansion.data.id, foreignExpansion.id);
  for (const key of Object.keys(foreignExpansion.data)) assert.equal(stream?.schema.properties[key]?.type, "string");
});
