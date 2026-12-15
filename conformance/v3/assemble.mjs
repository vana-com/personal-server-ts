#!/usr/bin/env node
// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Writes parameters.json: parameters.base.json with every parts/*.json merged onto it, parts in name order.
//
//   node conformance/v3/assemble.mjs           write parameters.json
//   node conformance/v3/assemble.mjs --check   exit 1 if parameters.json is not what the files assemble to
//
// A part is a partial parameters document. The rules:
//   - objects merge key by key;
//   - an array whose items are all objects with a string `name` (such as `clients`) merges by name: a part's item
//     replaces the base's item of that name whole, and items of the same name in two parts merge by these rules;
//   - any other array concatenates, base first, and an item equal to one already there is not added again;
//   - a part's value replaces the base's value;
//   - two parts that set one value differently are an error naming both parts and the path, and so is a value one
//     part sets as an object or array and another as something else.

import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));

const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const isNamedList = (value) => Array.isArray(value) && value.length > 0 && value.every((item) => isObject(item) && typeof item.name === "string");
const kind = (value) => (Array.isArray(value) ? "array" : isObject(value) ? "object" : "value");
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

function concatenate(into, items) {
  const out = [...into];
  for (const item of items) {
    if (!out.some((have) => same(have, item))) {
      out.push(item);
    }
  }
  return out;
}

// Merge part `b` (file `from`) onto the merged parts so far `a`. `owner` maps each path to the part that set it.
function mergeParts(a, b, from, path, owner) {
  if (a === undefined) {
    claim(b, from, path, owner);
    return b;
  }
  if (kind(a) !== kind(b) || (Array.isArray(a) && isNamedList(a) !== isNamedList(b) && a.length > 0 && b.length > 0)) {
    throw new Error(`${owner.get(path)} and ${from} set ${path} as different kinds of value`);
  }
  if (isObject(a)) {
    const out = { ...a };
    for (const [key, value] of Object.entries(b)) {
      out[key] = mergeParts(a[key], value, from, `${path}.${key}`, owner);
    }
    return out;
  }
  if (Array.isArray(a)) {
    if (isNamedList(a) || isNamedList(b)) {
      const out = [...a];
      for (const item of b) {
        const at = out.findIndex((have) => have.name === item.name);
        const itemPath = `${path}[name=${item.name}]`;
        if (at < 0) {
          claim(item, from, itemPath, owner);
          out.push(item);
        } else {
          out[at] = mergeParts(out[at], item, from, itemPath, owner);
        }
      }
      return out;
    }
    return concatenate(a, b);
  }
  if (!same(a, b)) {
    throw new Error(`${owner.get(path)} and ${from} set ${path} differently (${JSON.stringify(a)} and ${JSON.stringify(b)})`);
  }
  return a;
}

function claim(value, from, path, owner) {
  owner.set(path, from);
  if (isObject(value)) {
    for (const [key, child] of Object.entries(value)) {
      claim(child, from, `${path}.${key}`, owner);
    }
  } else if (isNamedList(value)) {
    for (const item of value) {
      claim(item, from, `${path}[name=${item.name}]`, owner);
    }
  }
}

// Lay the merged parts `b` over the base `a`: the parts win.
function overlay(a, b) {
  if (a === undefined || kind(a) !== kind(b)) {
    return b;
  }
  if (isObject(a)) {
    const out = { ...a };
    for (const [key, value] of Object.entries(b)) {
      out[key] = overlay(a[key], value);
    }
    return out;
  }
  if (Array.isArray(a)) {
    if (isNamedList(a) || isNamedList(b)) {
      const out = [...a];
      for (const item of b) {
        const at = out.findIndex((have) => isObject(have) && have.name === item.name);
        if (at < 0) {
          out.push(item);
        } else {
          out[at] = item;
        }
      }
      return out;
    }
    return concatenate(a, b);
  }
  return b;
}

export function assemble(dir = here) {
  const read = (file) => JSON.parse(readFileSync(join(dir, file), "utf8"));
  let names = [];
  try {
    names = readdirSync(join(dir, "parts"))
      .filter((name) => name.endsWith(".json"))
      .sort();
  } catch (error) {
    if (error.code !== "ENOENT") {
      throw error;
    }
  }
  const owner = new Map();
  let parts;
  for (const name of names) {
    const part = read(join("parts", name));
    if (!isObject(part)) {
      throw new Error(`parts/${name} is not a JSON object`);
    }
    parts = mergeParts(parts, part, `parts/${name}`, "", owner);
  }
  const base = read("parameters.base.json");
  return `${JSON.stringify(parts === undefined ? base : overlay(base, parts), null, 2)}\n`;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    const text = assemble();
    const target = join(here, "parameters.json");
    if (process.argv.includes("--check")) {
      let current = "";
      try {
        current = readFileSync(target, "utf8");
      } catch {}
      if (current !== text) {
        process.stderr.write("conformance/v3/parameters.json is not what its base and parts assemble to. Run node conformance/v3/assemble.mjs.\n");
        process.exit(1);
      }
    } else {
      writeFileSync(target, text);
    }
  } catch (error) {
    process.stderr.write(`assemble: ${error.message}\n`);
    process.exit(1);
  }
}
