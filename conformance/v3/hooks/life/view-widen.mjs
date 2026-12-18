#!/usr/bin/env node
// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// View evolution of the Personal Server (suite adapter contract section 4.12, fault `view-widen`). The suite names a
// stream, a view and one field the stream's schema declares; this publishes a new revision of the declaration that
// defines the view with the field added, through the server's own operator route (POST /pdpp/declarations). Nothing here
// decides an outcome: the suite reads the product's owner stream metadata afterwards to see whether the view evolved, and
// reads the grant issued before it to see whether the grant did.
//
//   node view-widen.mjs <stateDir> '{"stream","view","addField"}'     prints the view's fields as a JSON array
//
// Environment (set by the run for every launcher verb): PDPP_LISTEN_HTTP (the server's port) and PDPP_ENV_FILE (the file the
// launcher wrote, holding OPERATOR_TOKEN). The declaration is the one the launcher put in the server's state folder; a
// revision this script already published is kept under $stateDir/view-widen so the next widening builds on it.

import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const NOT_OFFERED = 3;
const object = (value) => (typeof value === "object" && value !== null && !Array.isArray(value) ? value : undefined);
const strings = (value) => (Array.isArray(value) && value.every((item) => typeof item === "string") ? value : undefined);
const schemaFields = (stream) => Object.keys(object(object(stream?.schema)?.properties) ?? {});
const fail = (message, code = 1) => {
  process.stderr.write(`view-widen: ${message}\n`);
  process.exit(code);
};

/** The declaration documents of the server's state folder, a revision this script published taking the place of the file it came from. */
export function declarationFiles(stateDir) {
  const boot = join(stateDir, "server", "declarations");
  const published = join(stateDir, "view-widen");
  const names = existsSync(boot) ? readdirSync(boot).filter((name) => name.endsWith(".json")) : [];
  return names.map((name) => {
    const path = existsSync(join(published, name)) ? join(published, name) : join(boot, name);
    return { name, document: object(JSON.parse(readFileSync(path, "utf8"))) };
  });
}

/** The revision of `document` with `view` widened by `addField`, or why it cannot be. */
export function widened(document, { stream, view, addField }) {
  const streamRow = (Array.isArray(document?.streams) ? document.streams : []).map(object).find((row) => row?.name === stream);
  const views = (Array.isArray(document?.views) ? document.views : []).map(object);
  const viewRow = views.find((row) => row?.name === view);
  const fields = strings(viewRow?.fields);
  if (!(streamRow && viewRow && fields)) return undefined;
  if (!schemaFields(streamRow).includes(addField)) return { refused: `the stream ${stream} declares no field ${addField}` };
  const next = fields.includes(addField) ? fields : [...fields, addField];
  const version = `${String(document.declaration_version ?? "views")}-widened-${randomBytes(4).toString("hex")}`;
  return {
    version,
    fields: next,
    document: { ...document, declaration_version: version, views: views.map((row) => (row === viewRow ? { ...row, fields: next } : row)) },
  };
}

async function main() {
  const [stateDir = "", argument = ""] = process.argv.slice(2);
  let wanted;
  try {
    wanted = JSON.parse(argument);
  } catch {
    return fail("the argument is not JSON");
  }
  const { stream, view, addField } = object(wanted) ?? {};
  if (![stream, view, addField].every((value) => typeof value === "string" && value)) return fail("the argument names no stream, view and field");
  const port = process.env.PDPP_LISTEN_HTTP;
  const envFile = process.env.PDPP_ENV_FILE;
  if (!(port && envFile && existsSync(envFile))) return fail("no server port or launcher env file", NOT_OFFERED);
  const operator = object(JSON.parse(readFileSync(envFile, "utf8")))?.OPERATOR_TOKEN;
  if (typeof operator !== "string" || !operator) return fail("the launcher holds no operator credential", NOT_OFFERED);
  for (const { name, document } of declarationFiles(stateDir)) {
    const made = widened(document, { stream, view, addField });
    if (!made) continue;
    if ("refused" in made) return fail(made.refused);
    const response = await fetch(`http://127.0.0.1:${port}/pdpp/declarations`, {
      method: "POST",
      headers: { authorization: `Bearer ${operator}`, "content-type": "application/json" },
      body: JSON.stringify(made.document),
      redirect: "error",
    });
    if (response.status !== 200) return fail(`the product answered HTTP ${response.status} to the revision`);
    const accepted = object(await response.json().catch(() => undefined));
    if (accepted?.version !== made.version || typeof accepted.digest !== "string") return fail("the product's answer does not name the revision just sent");
    mkdirSync(join(stateDir, "view-widen"), { recursive: true });
    writeFileSync(join(stateDir, "view-widen", name), JSON.stringify(made.document), { mode: 0o600 });
    process.stdout.write(`${JSON.stringify(made.fields)}\n`);
    return undefined;
  }
  return fail(`no declaration defines view ${view} on stream ${stream}`, NOT_OFFERED);
}

if (import.meta.url === `file://${process.argv[1]}`) await main();
