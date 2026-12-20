// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { confirmedForeignExpansionId, FOREIGN_SOURCE } from "../_suite/src/harness/seed/flip-res-foreign-source.ts";
import { resourceData } from "../_suite/src/harness/standins/resources-data.ts";

const json = (path: string) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));

test("alternate source declares a distinct related fixture bound to the actual expansion parent", () => {
  const { sourceAliases, seed: { foreign, foreignExpansion } } = json("../v3/parts/res.json");
  const declaration = json("../v3/server-declarations/conformance-seed.json");
  const { declared, expansion } = resourceData();
  const relation = declared[expansion.stream]?.relationships.find((value) => value.name === expansion.many);
  assert.ok(relation);
  assert.equal(sourceAliases[FOREIGN_SOURCE], declaration.source.id);
  assert.equal(foreign.stream, "seed_ref_targets");
  assert.notEqual(foreignExpansion.id, foreign.id);
  assert.equal(foreignExpansion.stream, relation.stream);
  assert.equal(typeof relation.foreign_key, "string");
  assert.equal(foreignExpansion.data[String(relation.foreign_key)], expansion.parent);
  const stream = declaration.streams.find((value: { name: string }) => value.name === foreignExpansion.stream);
  assert.deepEqual(stream?.primary_key, ["id"]);
  assert.equal(foreignExpansion.data.id, foreignExpansion.id);
  for (const key of Object.keys(foreignExpansion.data)) assert.equal(stream?.schema.properties[key]?.type, "string");
});

test("alternate-source witness is named only from a successful readback of the exact held row", () => {
  const { seed: { foreignExpansion: record } } = json("../v3/parts/res.json");
  const stream = record.stream;
  const instance = "observed-fixture-instance";
  const row = { id: record.id, instance_id: instance, data: record.data };
  const receipt = (rows: unknown[], status = 200) => ({ status, json: { data: rows } });
  assert.equal(confirmedForeignExpansionId(record, stream, instance, receipt([row])), record.id);
  assert.equal(confirmedForeignExpansionId(record, "another-stream", instance, receipt([row])), undefined);
  assert.equal(confirmedForeignExpansionId(record, stream, instance, receipt([row], 403)), undefined);
  assert.equal(confirmedForeignExpansionId(record, stream, instance, receipt([{ ...row, instance_id: "different" }])), undefined);
  assert.equal(confirmedForeignExpansionId(record, stream, instance, receipt([{ ...row, data: { id: row.id } }])), undefined);
});
