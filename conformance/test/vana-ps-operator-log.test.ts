// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { createOperatorLog, INVALID_STORED_TIME_MESSAGE, invalidTimeReports } from "../src/vana-ps-operator-log.ts";

test("the log returns only the chunks that arrived inside the window", () => {
  const log = createOperatorLog();
  log.push("a", 10);
  log.push("b", 20);
  log.push("c", 30);
  assert.equal(log.between(15, 30), "bc");
  assert.equal(log.between(0, 5), "");
});

test("a pretty-printed notice yields the stream, key and field, and nothing else", () => {
  const text = `[12:00:00.001] INFO: started\n[12:00:01.002] WARN: ${INVALID_STORED_TIME_MESSAGE}\n    stream: "notes"\n    recordKey: "n5"\n    field: "created_at"\n[12:00:02.003] INFO: done\n`;
  assert.deepEqual(invalidTimeReports(text), [{ stream: "notes", id: "n5", field: "created_at" }]);
});

test("a JSON notice and two notices in a row are each read", () => {
  const one = JSON.stringify({ level: 40, stream: "notes", recordKey: "n5", field: "created_at", msg: INVALID_STORED_TIME_MESSAGE });
  const two = JSON.stringify({ level: 40, stream: "notes", recordKey: "n6", field: "created_at", msg: INVALID_STORED_TIME_MESSAGE });
  assert.deepEqual(invalidTimeReports(`${one}\n${two}\n`), [
    { stream: "notes", id: "n5", field: "created_at" },
    { stream: "notes", id: "n6", field: "created_at" },
  ]);
});

test("text with no notice, or a notice missing a member, reports nothing", () => {
  assert.deepEqual(invalidTimeReports("WARN: something else\n"), []);
  assert.deepEqual(invalidTimeReports(`WARN: ${INVALID_STORED_TIME_MESSAGE}\n    stream: "notes"\n`), []);
});
