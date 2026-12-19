#!/usr/bin/env node
// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Stored-state faults of the Personal Server, made from outside while the server is stopped. The launcher's `fault` action
// (and `up --config` for `historyLoss` and `storeFault`) calls this with the server's state folder; the suite never learns
// the file names or the schema. Nothing here runs inside the product, and no row a route could make is made: the stored
// pages and documents are damaged as a failing disk or an older writer would leave them.
//
//   node state-fault.mjs <name> <serverStateDir> [argument]
//
// Names (exit 0 done, 3 not offered, 1 failed):
//   history-loss                   remove the whole authorization history store (database and write-ahead sidecars)
//   internal-fault                 copy the record database aside, then overwrite the record table's root pages
//   internal-fault-repair          put the copy back; internal-fault-discard removes it
//   legacy-authorization [grant]   the stored grant (every grant without an argument) loses its required-fields lists,
//                                  with the integrity value rewritten to match (an intact record of an older writer)
//   stored-change family-unlinked <grant>  the grant's client token rows lose the stored link to their refresh family
//                                  (family_id null, as an older writer that stored no link left them; AS-21)
//   missing-binding <grant>        the stored grant loses the member that binds it to its client, integrity rewritten
//   grant-version <grant> <v>      the stored grant under another version, integrity rewritten
//   grant-text <grant> <text>      text where the grant document belongs, integrity rewritten
//   grant-unsealed <grant>         the stored grant document changed with the integrity value left as issued (corruption)
//   stored-change <change> <grant> [selector]
//                                  one change of one stored grant of the suite's closed list (contract 6.4): kind-unknown,
//                                  kind-case (the kind of the grant's access tokens), floor-not-array, floor-not-granted,
//                                  floor-absent, floor-emptied, floor-non-string, floor-duplicate (the frozen required_fields
//                                  of every stream, or of the selector's stream), declaration-revision, grant-major (the
//                                  version the selector gives, 9000.1.0 without one). Grant documents are sealed again; prints
//                                  {"before": <streams or kinds>, "after": ...} read from the file
//                                  grant-read (no change; {before, after} are both the stored grant's {sha256, scope}) and
//                                  grant-widen (the selector is the comma-separated wider field list; the integrity value is
//                                  left as issued, so the record is corrupt, not re-sealed): the grant-integrity trial, Core 10.3-1
//   unsupported-version | malformed-shape   the store's version row names a version no build supports / holds text
//   empty-store                    replace the authorization store with an empty one (database, sidecars, anchor, journal)
//   db-copy <id> | db-restore <id> copy / restore the authorization database and its sidecars only
//   family-unlinked <grant>        the grant's client token rows lose their refresh-family link (family_id NULL),
//                                  as an older writer that stored no link would leave them (AS-21 upgrade premise)
//   history-devices                print, as JSON, the device (st_dev) of each file the history is kept in (the server may be up)
// The faults `field-lookup`, `unsafe-projection`, `expired-checkpoint` and `invalid-stored-time` are not offered (exit 3):
// the server keeps no store of them that can be damaged, and the kit adds none.

import { createHash } from "node:crypto";
import { copyFile, mkdir, open, readdir, rm } from "node:fs/promises";
import { existsSync } from "node:fs";
import { stat } from "node:fs/promises";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

const AUTH = "pdpp-auth.db";
const RECORDS = "index.db";
const SIDECARS = ["-wal", "-shm"];
const DATABASE_FILES = [AUTH, ...SIDECARS.map((suffix) => `${AUTH}${suffix}`)];

const [name, stateDir, ...rest] = process.argv.slice(2);
if (!(name && stateDir)) {
  process.stderr.write("usage: state-fault.mjs <name> <serverStateDir> [argument]\n");
  process.exit(1);
}

const sha256 = (text) => createHash("sha256").update(text).digest("hex");
const isObject = (value) => typeof value === "object" && value !== null && !Array.isArray(value);
const parse = (text) => {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
};

function editGrant(grantId, edit, integrity) {
  const db = new DatabaseSync(join(stateDir, AUTH));
  try {
    const rows = grantId
      ? db.prepare("SELECT grant_id, grant_json FROM pdpp_grants WHERE grant_id = ?").all(grantId)
      : db.prepare("SELECT grant_id, grant_json FROM pdpp_grants").all();
    if (grantId && rows.length === 0) throw new Error(`The stopped server's store holds no grant ${grantId}`);
    for (const row of rows) {
      const document = parse(row.grant_json);
      if (!isObject(document)) throw new Error(`The stored grant ${row.grant_id} is not a document this control can change`);
      const next = edit(document);
      const text = typeof next === "string" ? next : JSON.stringify(next);
      db.prepare("UPDATE pdpp_grants SET grant_json = ? WHERE grant_id = ?").run(text, row.grant_id);
      if (integrity === "sealed") {
        db.prepare("INSERT INTO pdpp_grant_integrity (grant_id, integrity) VALUES (?, ?) ON CONFLICT(grant_id) DO UPDATE SET integrity = excluded.integrity").run(row.grant_id, sha256(text));
      }
    }
  } finally {
    db.close();
  }
}

const withoutRequiredFields = (document) => ({
  ...document,
  streams: Array.isArray(document.streams) ? document.streams.map(({ required_fields: _required, ...stream }) => stream) : document.streams,
});
const withoutClient = ({ client: _client, ...document }) => document;

function damageVersion(value) {
  const db = new DatabaseSync(join(stateDir, AUTH));
  try {
    if (db.prepare("SELECT version FROM pdpp_state_meta WHERE id = 1").all().length !== 1) throw new Error("The stopped server's store has no version row to damage");
    db.prepare("UPDATE pdpp_state_meta SET version = ? WHERE id = 1").run(value);
  } finally {
    db.close();
  }
}

const backupOf = () => `${stateDir}.record-store-fault-backup`;

async function damageRecordStore() {
  const path = join(stateDir, RECORDS);
  const db = new DatabaseSync(path);
  let pageSize;
  let roots;
  try {
    // Merge the log into the file, as a clean stop does; the damage and the copy then concern one file.
    db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
    pageSize = Number(db.prepare("PRAGMA page_size").get().page_size);
    roots = db.prepare("SELECT rootpage FROM sqlite_master WHERE rootpage > 0 AND tbl_name = 'pdpp_records'").all().map((row) => Number(row.rootpage));
  } finally {
    db.close();
  }
  if (roots.length === 0) throw new Error("The stopped server's record database has no record table to damage");
  await mkdir(backupOf(), { recursive: true });
  await copyFile(path, join(backupOf(), RECORDS));
  const file = await open(path, "r+");
  try {
    for (const root of roots) await file.write(Buffer.alloc(pageSize, 0xff), 0, pageSize, (root - 1) * pageSize);
    await file.sync();
  } finally {
    await file.close();
  }
}

/** Every file of the authorization store: the database, its sidecars, the history anchor and the pending-action journal. */
async function authorizationFiles() {
  return (await readdir(stateDir)).filter((file) => file === AUTH || file.startsWith(`${AUTH}-`) || file.startsWith(`${AUTH}.`));
}

const UNGRANTED_FIELD = "fixture_field_the_grant_does_not_list";
const UNKNOWN_KIND = "https://fixture.invalid/unrecognized-kind";

function readGrant(grantId) {
  const db = new DatabaseSync(join(stateDir, AUTH), { readOnly: true });
  try {
    const row = db.prepare("SELECT grant_json FROM pdpp_grants WHERE grant_id = ?").get(grantId);
    if (!row) throw new Error(`The stopped server's store holds no grant ${grantId}`);
    const document = parse(row.grant_json);
    if (!isObject(document)) throw new Error(`The stored grant ${grantId} is not a document`);
    return document;
  } finally {
    db.close();
  }
}

/** The stored kind of every access token of the grant, changed with the table's check switched off for this connection. */
function setTokenKind(grantId, kind) {
  const db = new DatabaseSync(join(stateDir, AUTH));
  try {
    db.exec("PRAGMA ignore_check_constraints = ON");
    // `token:<sha256 hex>`: one stored token named by its digest (an owner's bearer has no grant, contract 6.4).
    if (grantId.startsWith("token:")) {
      const hash = grantId.slice("token:".length);
      const before = db.prepare("SELECT token_kind FROM pdpp_access_tokens WHERE token_hash = ?").all(hash).map((row) => row.token_kind);
      const changed = db.prepare("UPDATE pdpp_access_tokens SET token_kind = ? WHERE token_hash = ?").run(kind, hash).changes;
      if (Number(changed) !== 1) throw new Error("The stopped server's store does not hold exactly one access token with that digest");
      const after = db.prepare("SELECT token_kind FROM pdpp_access_tokens WHERE token_hash = ?").all(hash).map((row) => row.token_kind);
      if (after.some((value) => value !== kind)) throw new Error("The stored token kind did not read back as written");
      return { before, after };
    }
    const before = db.prepare("SELECT token_kind FROM pdpp_access_tokens WHERE grant_id = ?").all(grantId).map((row) => row.token_kind);
    const changed = db.prepare("UPDATE pdpp_access_tokens SET token_kind = ? WHERE grant_id = ?").run(kind, grantId).changes;
    if (Number(changed) === 0) throw new Error(`The stopped server's store holds no access token of grant ${grantId}`);
    const after = db.prepare("SELECT token_kind FROM pdpp_access_tokens WHERE grant_id = ?").all(grantId).map((row) => row.token_kind);
    if (after.some((value) => value !== kind)) throw new Error("The stored token kind did not read back as written");
    return { before, after };
  } finally {
    db.close();
  }
}

/** The grant's client token rows with the refresh-family link removed, read back; returns the links before and after. */
function unlinkFamily(grantId) {
  if (!grantId) throw new Error("family-unlinked needs the grant whose family link is removed");
  const db = new DatabaseSync(join(stateDir, AUTH));
  try {
    const links = () => db.prepare("SELECT family_id FROM pdpp_access_tokens WHERE grant_id = ? AND token_kind = 'client'").all(grantId).map((row) => row.family_id);
    const before = links();
    if (before.length === 0) throw new Error(`The stopped server's store holds no client token of grant ${grantId}`);
    db.prepare("UPDATE pdpp_access_tokens SET family_id = NULL WHERE grant_id = ? AND token_kind = 'client'").run(grantId);
    const after = links();
    if (after.some((value) => value !== null)) throw new Error("The stored family link did not read back as removed");
    return { before, after };
  } finally {
    db.close();
  }
}

/** Change `required_fields` of the selected streams (all without a selector); read back; returns the streams before and after. */
function changeFloor(grantId, selector, floorOf, readsBack) {
  const affected = (stream) => selector === undefined || stream.name === selector;
  const before = readGrant(grantId).streams;
  editGrant(grantId, (document) => ({
    ...document,
    streams: document.streams.map((stream) => {
      if (!affected(stream)) return stream;
      const { required_fields: floor, ...rest } = stream;
      const next = floorOf(Array.isArray(floor) ? floor : [], Array.isArray(stream.fields) ? stream.fields : []);
      return next === undefined ? rest : { ...rest, required_fields: next };
    }),
  }), "sealed");
  const after = readGrant(grantId).streams;
  const touched = after.filter(affected);
  if (touched.length === 0 || !touched.every((stream) => readsBack(stream.required_fields))) throw new Error("The stored grant did not read back as written");
  return { before, after };
}

/** The stored grant as the file holds it: the digest of the exact document text, and its `stream:field` labels. */
function storedGrantReading(grantId) {
  const db = new DatabaseSync(join(stateDir, AUTH), { readOnly: true });
  try {
    const row = db.prepare("SELECT grant_json FROM pdpp_grants WHERE grant_id = ?").get(grantId);
    if (!row) throw new Error(`The stopped server's store holds no grant ${grantId}`);
    const document = parse(row.grant_json);
    const streams = isObject(document) && Array.isArray(document.streams) ? document.streams : [];
    return {
      sha256: sha256(row.grant_json),
      scope: streams.flatMap((stream) => (isObject(stream) && Array.isArray(stream.fields) ? stream.fields.map((field) => `${stream.name}:${field}`) : [])),
    };
  } finally {
    db.close();
  }
}

function storedChange(change, grantId, selector) {
  switch (change) {
    case "grant-read": {
      // No change: the digest the later decisions are tied to is read from the file the server will read (Core 10.3-1 trial).
      const reading = storedGrantReading(grantId);
      return { before: reading, after: reading };
    }
    case "grant-shape": {
      // No change: what the file holds for the grant's version, its client binding and its streams' required-fields lists.
      const document = readGrant(grantId);
      const streams = Array.isArray(document.streams) ? document.streams : [];
      const reading = { version: typeof document.version === "string" ? document.version : null, bound: document.client !== undefined && document.client !== null, floor: streams.length > 0 && streams.every((stream) => isObject(stream) && Array.isArray(stream.required_fields)) };
      return { before: reading, after: reading };
    }
    case "grant-widen": {
      // Corruption: every stream's field list becomes the selector's comma-separated list; the integrity value stays as issued.
      const fields = String(selector ?? "").split(",").filter(Boolean);
      if (fields.length === 0) throw new Error("grant-widen needs the wider field list as its selector");
      const before = storedGrantReading(grantId);
      editGrant(grantId, (document) => ({ ...document, streams: (Array.isArray(document.streams) ? document.streams : []).map((stream) => ({ ...stream, fields })) }), "unsealed");
      const after = storedGrantReading(grantId);
      if (after.sha256 === before.sha256) throw new Error("The stored grant did not read back as widened");
      return { before, after };
    }
    case "family-unlinked":
      return unlinkFamily(grantId);
    case "family-link": {
      // No change: the refresh-family link of the grant's client token rows as stored (AS-21 reads both families back).
      const db = new DatabaseSync(join(stateDir, AUTH), { readOnly: true });
      try {
        const links = db.prepare("SELECT family_id FROM pdpp_access_tokens WHERE grant_id = ? AND token_kind = 'client'").all(grantId).map((row) => row.family_id);
        if (links.length === 0) throw new Error(`The stopped server's store holds no client token of grant ${grantId}`);
        return { before: links, after: links };
      } finally {
        db.close();
      }
    }
    case "kind-unknown":
      return setTokenKind(grantId, UNKNOWN_KIND);
    case "kind-case":
      return setTokenKind(grantId, "Client");
    case "floor-emptied":
      return changeFloor(grantId, selector, () => [], (value) => Array.isArray(value) && value.length === 0);
    case "floor-not-granted":
      return changeFloor(grantId, selector, (floor) => [...floor, UNGRANTED_FIELD], (value) => Array.isArray(value) && value.includes(UNGRANTED_FIELD));
    case "floor-not-array":
      return changeFloor(grantId, selector, (floor) => floor[0] ?? "id", (value) => typeof value === "string");
    case "floor-absent":
      return changeFloor(grantId, selector, () => undefined, (value) => value === undefined);
    case "floor-non-string":
      return changeFloor(grantId, selector, (floor) => [...floor, 1], (value) => Array.isArray(value) && value.includes(1));
    case "floor-duplicate":
      return changeFloor(grantId, selector, (floor, fields) => [...floor, floor[0] ?? fields[0] ?? "id"], (value) => Array.isArray(value) && new Set(value).size < value.length);
    case "declaration-revision": {
      const version = selector ?? "9000.1.0";
      const before = readGrant(grantId).source_declaration;
      editGrant(grantId, (document) => ({ ...document, source_declaration: { ...document.source_declaration, version } }), "sealed");
      const after = readGrant(grantId).source_declaration;
      if (after?.version !== version) throw new Error("The stored grant did not read back as written");
      return { before, after };
    }
    case "binding-absent": {
      const before = readGrant(grantId).client ?? null;
      editGrant(grantId, withoutClient, "sealed");
      const after = readGrant(grantId).client ?? null;
      if (after !== null) throw new Error("The stored grant did not read back without its client binding");
      return { before, after };
    }
    case "grant-major": {
      const version = selector ?? "9000.1.0";
      const before = readGrant(grantId).version;
      editGrant(grantId, (document) => ({ ...document, version }), "sealed");
      const after = readGrant(grantId).version;
      if (after !== version) throw new Error("The stored grant did not read back as written");
      return { before, after };
    }
    case "family-unlinked": {
      // AS-21: the stored rows an older writer left, with no link between the grant's client tokens and their
      // refresh family. Read back from the file, with the store version the reader will open.
      const db = new DatabaseSync(join(stateDir, AUTH));
      try {
        const rows = () => db.prepare("SELECT family_id FROM pdpp_access_tokens WHERE grant_id = ? AND token_kind = 'client'").all(grantId).map((row) => row.family_id);
        const before = rows();
        if (before.length === 0) throw new Error(`The stopped server's store holds no client token of grant ${grantId}`);
        db.prepare("UPDATE pdpp_access_tokens SET family_id = NULL WHERE grant_id = ? AND token_kind = 'client'").run(grantId);
        const after = rows();
        if (after.some((value) => value !== null)) throw new Error("The stored family link did not read back as removed");
        const version = db.prepare("SELECT version FROM pdpp_state_meta WHERE id = 1").get()?.version;
        return { before, after, ...(typeof version === "number" && { version }) };
      } finally {
        db.close();
      }
    }
    default:
      process.stderr.write(`[state-fault] not offered: stored change ${change}\n`);
      process.exit(3);
  }
}

const copies = (id) => join(`${stateDir}.db-only-backup`, id);

try {
  switch (name) {
    case "history-loss":
      for (const file of DATABASE_FILES) await rm(join(stateDir, file), { force: true });
      break;
    case "internal-fault":
      await damageRecordStore();
      break;
    case "internal-fault-repair":
      for (const suffix of SIDECARS) await rm(join(stateDir, `${RECORDS}${suffix}`), { force: true });
      await copyFile(join(backupOf(), RECORDS), join(stateDir, RECORDS));
      break;
    case "internal-fault-discard":
      await rm(backupOf(), { recursive: true, force: true });
      break;
    case "legacy-authorization":
      editGrant(rest[0], withoutRequiredFields, "sealed");
      break;
    case "missing-binding":
      editGrant(rest[0], withoutClient, "sealed");
      break;
    case "grant-version":
      editGrant(rest[0], (document) => ({ ...document, version: rest[1] }), "sealed");
      break;
    case "grant-text":
      editGrant(rest[0], () => rest[1], "sealed");
      break;
    case "grant-unsealed":
      editGrant(rest[0], (document) => document, "unsealed");
      break;
    case "unsupported-version":
      damageVersion(999);
      break;
    case "malformed-shape":
      damageVersion("malformed");
      break;
    case "empty-store":
      for (const file of await authorizationFiles()) await rm(join(stateDir, file), { force: true });
      break;
    case "db-copy": {
      const saved = copies(rest[0]);
      await mkdir(saved, { recursive: true });
      for (const file of DATABASE_FILES) {
        if (existsSync(join(stateDir, file))) await copyFile(join(stateDir, file), join(saved, file));
        else await rm(join(saved, file), { force: true });
      }
      break;
    }
    case "db-restore": {
      const saved = copies(rest[0]);
      if (!existsSync(saved)) throw new Error(`No database copy ${rest[0]}`);
      for (const file of DATABASE_FILES) {
        if (existsSync(join(saved, file))) await copyFile(join(saved, file), join(stateDir, file));
        else await rm(join(stateDir, file), { force: true });
      }
      break;
    }
    case "history-devices": {
      // Core 1828: whether the history is on one disk is a fact about the machine, read from outside the product. A file the
      // product has not created yet is read as its directory, where the product creates it.
      const files = [["database", AUTH], ["anchor", `${AUTH}.history-anchor.json`], ["pending-action journal", `${AUTH}.pending-owner-actions.jsonl`]];
      const out = [];
      for (const [label, file] of files) {
        const path = join(stateDir, file);
        const present = existsSync(path);
        const at = await stat(present ? path : stateDir, { bigint: true });
        out.push({ name: label, device: at.dev.toString(), read: present ? `st_dev of ${path}` : `st_dev of ${stateDir} (${path} is not created until its first record)` });
      }
      process.stdout.write(`${JSON.stringify({ files: out })}\n`);
      break;
    }
    case "family-unlinked":
      process.stdout.write(JSON.stringify(unlinkFamily(rest[0])));
      break;
    case "stored-change":
      process.stdout.write(JSON.stringify(storedChange(rest[0], rest[1], rest[2])));
      break;
    case "field-lookup":
    case "unsafe-projection":
    case "expired-checkpoint":
    case "invalid-stored-time":
      process.stderr.write(`[state-fault] not offered: ${name}\n`);
      process.exit(3);
      break;
    default:
      process.stderr.write(`[state-fault] unknown fault ${name}\n`);
      process.exit(1);
  }
} catch (error) {
  process.stderr.write(`[state-fault] ${name} failed: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
}
