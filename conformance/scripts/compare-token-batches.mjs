// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// A standalone comparer of two batches of continuation tokens. It imports nothing from the suite or the kit, so the party that
// compares the tokens is a different program from the code that fetched them and from the judge that reads the answer.
//
//   stdin:  {"original": string[], "changed": string[]}   (each batch needs at least 2 tokens)
//   stdout: {"equalitySignalled": boolean, "orderingSignalled": boolean}
//
// equalitySignalled: each batch holds exactly one distinct value, and the two values differ. That is what a token would
// show if its bytes followed the position it names, so that a change in the position changed the token.
// orderingSignalled: every original token sorts strictly before every changed token, or every one sorts strictly after.
// Perfect separation of two random 16-token draws is a 2 in C(32,16) event (about 1 in 600 million), so it is not noise.
// Only token text is compared, never decoded; no token is printed.
import { readFileSync } from "node:fs";

const input = JSON.parse(readFileSync(0, "utf8"));
const batch = (value) => {
  if (!Array.isArray(value) || value.length < 2 || !value.every((token) => typeof token === "string" && token.length > 0)) {
    throw new Error("each batch needs at least 2 non-empty token strings");
  }
  return value;
};
const original = batch(input.original);
const changed = batch(input.changed);
const before = new Set(original);
const after = new Set(changed);
const equalitySignalled = before.size === 1 && after.size === 1 && original[0] !== changed[0];
const below = original.every((left) => changed.every((right) => left < right));
const above = original.every((left) => changed.every((right) => left > right));
process.stdout.write(`${JSON.stringify({ equalitySignalled, orderingSignalled: below || above })}\n`);
