import { isStreamAead } from "../../../core/src/stream-sync/stream-aead.js";
import { createHash } from "node:crypto";
import { keccak256, stringToHex } from "viem";
import { endRequest } from "../../../core/src/test-utils/run-end.js";
import { readLogState } from "../../../core/src/localdb/log-state.js";
import { phoneKeyPieceBudget } from "../../../core/src/localdb/log-key-pieces.js";
import { LOG_PREVIEW_SCHEMA } from "../../../core/src/localdb/log-preview.js";
import { handleLitePdppRecordList } from "../../../lite/src/pdpp-records.js";
import { MIGRATIONS } from "../../../core/src/localdb/schema.js";
import { AmbiguousRegistryReplyError } from "../../../core/src/stream-sync/ports.js";
import type {
  StreamLogAttempt,
  StreamLogReplicationEvidence,
} from "../../../core/src/localdb/log-replication-evidence.js";
import { afterEach, expect, it } from "vitest";
import {
  CONNECTION_ID,
  CONTROL,
  LOG,
  OWNER,
  closeWorldDrivers,
  tempDbFile,
  world,
} from "./log-world.test-utils.js";

afterEach(closeWorldDrivers);

function fixtureEvidence(
  w: Awaited<ReturnType<typeof world>>,
  state: { finalizedThrough: number; revoked?: boolean },
  attempts: ReadonlyMap<number, StreamLogAttempt> = new Map(),
): StreamLogReplicationEvidence {
  return {
    environment: "test",
    async readSlot({ position }) {
      const log = w.gateway.versions.get(LOG) ?? [];
      const current = log[position - 1];
      if (!current) return { kind: "absent" };
      const previous = log[position - 2];
      const attempt = attempts.get(position);
      const control = w.gateway.versions.get(CONTROL)![0]!;
      return {
        kind: "receipt",
        metadata: attempt?.request.rows.find((row) => row.scope === LOG)
          ?.metadata,
        receipt: {
          environment: "test",
          owner: OWNER,
          generation: 1,
          scope: LOG,
          position,
          attemptId: attempt?.attemptId ?? current.dataHash,
          writer: current.signature ?? "0x01",
          acceptedAt: 1_000 * position,
          predecessor: previous
            ? {
                position: position - 1,
                dataHash: previous.dataHash,
                metadataHash: previous.metadataHash,
              }
            : null,
          control: attempt?.control ?? {
            position: 1,
            dataHash: control.dataHash,
            metadataHash: control.metadataHash,
          },
          members: attempt?.request.rows.map((row) => ({
            scope: row.scope,
            position: Number(row.expectedVersion),
            dataHash: row.dataHash,
            metadataHash: row.metadataHash,
          })) ?? [
            {
              scope: LOG,
              position,
              dataHash: current.dataHash,
              metadataHash: current.metadataHash,
            },
          ],
          signature: "0xface",
          ...(position <= state.finalizedThrough && {
            disposition: {
              kind: "finalized" as const,
              block: { number: position, hash: "0xface" },
              signature: "0xface",
            },
          }),
        },
      };
    },
    async verifyReceipt(receipt) {
      return receipt.signature === "0xface";
    },
    async verifyFinality(receipt) {
      return receipt.disposition?.block.number === receipt.position;
    },
    async writerAuthority() {
      return state.revoked ? "revoked" : "current";
    },
  };
}

it("folds an accepted segment for the owner and removes its rows, history and completion when another segment finalizes", async () => {
  const w = await world({ streams: 2 });
  const sender = await w.device("sender");
  const winner = await w.device("winner");
  const state = { finalizedThrough: 1 };
  const reader = await w.device("reader", {
    replication: fixtureEvidence(w, state),
  });

  await sender.run("seed", [{ stream: "s0", id: "row", v: 1 }], {
    selected: ["s0"],
  });
  await sender.cycle();
  await reader.sync.apply();
  await winner.cycle();
  expect(await reader.position()).toBe(1);

  await sender.run(
    "loser",
    [
      { stream: "s0", id: "row", v: 2 },
      { stream: "s1", id: "withdrawn" },
    ],
    { observedAt: 4_000 },
  );
  await sender.cycle();
  await reader.sync.apply();

  expect(await reader.position()).toBe(1);
  expect(await reader.records()).toEqual(['s0/row={"id":"row","v":1}']);
  const row = { connectionId: CONNECTION_ID, stream: "s0", recordKey: "row" };
  const withdrawn = { ...row, stream: "s1", recordKey: "withdrawn" };
  expect(await reader.sync.ownerRecords.getRecord(row)).toMatchObject({
    body: '{"id":"row","v":2}',
    confirmation: "provisional",
  });
  expect(await reader.sync.ownerRecords.getRecord(withdrawn)).toMatchObject({
    confirmation: "provisional",
  });

  expect(await reader.sync.query.getRecord(row)).toMatchObject({
    body: '{"id":"row","v":1}',
  });
  const link = () => ({ connector: "fixture", namespace: "" });
  const grant = reader.sync.recordsFor(link);
  expect(
    await grant.getRecord({ ...withdrawn, connectionId: "instance" }),
  ).toMatchObject({
    body: '{"id":"withdrawn"}',
  });
  expect(
    await grant.getRecord({ ...row, connectionId: "instance" }),
  ).toMatchObject({
    body: '{"id":"row","v":2}',
  });
  const history = reader.sync.changesFor(link);
  const held = await history("s0", {
    purpose: "listing",
    instanceIds: ["instance"],
    limit: 10,
  });
  expect(held.data[0]?.data).toEqual({ id: "row", v: 2 });
  expect(held.nextChangesSince).toBeDefined();
  const exported = await reader.sync.resolver.resolve({
    scope: "pdpp.fixture.s0",
    connection: null,
    cursor: null,
    legacyFile: false,
    isOwnerView: false,
    requireRegistered: false,
  });
  expect(exported.kind).toBe("view");
  if (exported.kind !== "view") throw new Error("accepted export unavailable");
  expect(JSON.parse(await new Response(exported.body).text()).data).toEqual({
    records: [{ id: "row", v: 2 }],
  });

  const paid = await reader.sync.resolver.resolve({
    scope: "pdpp.fixture.s0",
    connection: null,
    cursor: null,
    legacyFile: false,
    isOwnerView: false,
    requireRegistered: true,
  });
  expect(paid.kind).toBe("view");
  if (paid.kind !== "view") throw new Error("finalized paid read unavailable");
  expect(paid.served).toMatchObject({ scope: LOG, version: 1 });
  const body = await new Response(paid.body).text();
  expect(JSON.parse(body).data).toEqual({ records: [{ id: "row", v: 1 }] });

  await sender.run("dependent", [{ stream: "s1", id: "dependent" }], {
    full: false,
  });
  await sender.cycle();
  await reader.sync.apply();
  const dependent = { ...withdrawn, recordKey: "dependent" };
  expect(await reader.sync.ownerRecords.getRecord(dependent)).toMatchObject({
    confirmation: "provisional",
  });
  w.gateway.versions.get(LOG)!.splice(1);
  await winner.run("winner", [{ stream: "s0", id: "row", v: 3 }], {
    selected: ["s0"],
    observedAt: 3_000,
  });
  await winner.cycle();
  state.finalizedThrough = 2;
  await reader.sync.apply();
  await reader.sync.apply();

  expect(await reader.position()).toBe(2);
  await expect(
    history("s0", {
      purpose: "listing",
      instanceIds: ["instance"],
      limit: 10,
      changesSince: held.nextChangesSince,
    }),
  ).rejects.toThrow(/cursor/i);
  expect(
    await grant.getRecord({ ...withdrawn, connectionId: "instance" }),
  ).toBeNull();
  expect(
    await grant.getRecord({ ...row, connectionId: "instance" }),
  ).toMatchObject({
    body: '{"id":"row","v":3}',
  });
  expect(await reader.sync.ownerRecords.getRecord(row)).toMatchObject({
    body: '{"id":"row","v":3}',
    confirmation: "finalized",
  });
  expect(await reader.sync.ownerRecords.getRecord(withdrawn)).toBeNull();
  expect(await reader.sync.ownerRecords.getRecord(dependent)).toBeNull();
  expect(await reader.records()).toEqual(['s0/row={"id":"row","v":3}']);
  expect(
    await reader.db.query(
      "SELECT stream,record_key,stamp_o FROM record_changes WHERE origin='remote' ORDER BY seq",
    ),
  ).toEqual([
    { stream: "s0", record_key: "row", stamp_o: 1001 },
    { stream: "s0", record_key: "row", stamp_o: 3000 },
  ]);
  expect(
    await reader.db.query(
      "SELECT complete FROM stream_state WHERE stream='s1'",
    ),
  ).toEqual([]);
});

it("keeps the verified acceptance time of each record version across finality and restart", async () => {
  const w = await world({ streams: 1 });
  const state = { finalizedThrough: 0, revoked: false };
  const sender = await w.device("sender");
  const reader = await w.device("reader", {
    dbFile: tempDbFile(),
    replication: fixtureEvidence(w, state),
  });
  const stream = { connectionId: CONNECTION_ID, stream: "s0" };
  const list = async (device: typeof reader) => {
    const res = await handleLitePdppRecordList(
      new Request(
        "http://ps.test/v1/streams/s0/records?source=fixture&order=desc",
        {
          headers: { Prefer: "count=exact" },
        },
      ),
      "s0",
      {
        localSync: async () => device.sync,
        accountStorageMode: { owner: OWNER, read: () => "switched" },
        authorizeOwner: async () => {},
        ownerAddress: () => OWNER,
      },
    );
    expect(res.status, await res.clone().text()).toBe(200);
    return res.json();
  };

  await reader.run("local", [{ stream: "s0", id: "local" }], { full: false });
  expect((await reader.sync.ownerRecords.listRecords(stream)).records).toEqual([
    expect.objectContaining({
      recordKey: "local",
      confirmation: "local",
      acceptedAt: null,
    }),
  ]);

  await sender.run("first", [{ stream: "s0", id: "first" }], { full: false });
  await sender.cycle();
  await reader.sync.apply();
  expect(
    await reader.sync.ownerRecords.getRecord({ ...stream, recordKey: "first" }),
  ).toMatchObject({
    confirmation: "provisional",
    acceptedAt: "1970-01-01T00:00:01.000Z",
  });
  expect(await list(reader)).toMatchObject({
    data: [
      { id: "local", confirmation: "local", acceptedAt: null },
      {
        id: "first",
        confirmation: "provisional",
        acceptedAt: "1970-01-01T00:00:01.000Z",
      },
    ],
    meta: { count: { kind: "exact", value: 2 } },
  });

  state.finalizedThrough = 1;
  await reader.sync.apply();
  await sender.run("second", [{ stream: "s0", id: "second" }], { full: false });
  await sender.cycle();
  state.finalizedThrough = 2;
  await reader.sync.apply();
  const reopened = await reader.restart();
  const { records } = await reopened.sync.ownerRecords.listRecords(stream);
  expect(records).toEqual([
    expect.objectContaining({
      recordKey: "first",
      confirmation: "finalized",
      acceptedAt: "1970-01-01T00:00:01.000Z",
    }),
    expect.objectContaining({
      recordKey: "local",
      confirmation: "local",
      acceptedAt: null,
    }),
    expect.objectContaining({
      recordKey: "second",
      confirmation: "finalized",
      acceptedAt: "1970-01-01T00:00:02.000Z",
    }),
  ]);
  expect((await list(reopened)).data).toMatchObject([
    {
      id: "second",
      confirmation: "finalized",
      acceptedAt: "1970-01-01T00:00:02.000Z",
    },
    { id: "local", confirmation: "local", acceptedAt: null },
    {
      id: "first",
      confirmation: "finalized",
      acceptedAt: "1970-01-01T00:00:01.000Z",
    },
  ]);

  await sender.run("withdrawn", [{ stream: "s0", id: "withdrawn" }], {
    full: false,
  });
  await sender.cycle();
  await reopened.sync.apply();
  expect((await list(reopened)).data).toContainEqual(
    expect.objectContaining({ id: "withdrawn", confirmation: "provisional" }),
  );

  state.revoked = true;
  await reopened.sync.apply();
  expect((await list(reopened)).data).not.toContainEqual(
    expect.objectContaining({ id: "withdrawn" }),
  );
});

it("migrates a finalized record whose version has no stored acceptance time", async () => {
  const w = await world({ streams: 1 });
  const sender = await w.device("sender");
  const reader = await w.device("reader", {
    dbFile: tempDbFile(),
    replication: fixtureEvidence(w, { finalizedThrough: 1 }),
  });
  await sender.run("seed", [{ stream: "s0", id: "row" }]);
  await sender.cycle();
  await reader.sync.apply();

  await sender.run("held", [{ stream: "s0", id: "held" }], { full: false });
  await sender.cycle();
  await reader.sync.apply();

  // Recreate the prior schema with its original durable record and log rows.
  await reader.db.batch([
    { sql: "DROP VIEW log_accepted_records" },
    { sql: "ALTER TABLE log_final_records DROP COLUMN accepted_at" },
    { sql: "ALTER TABLE log_preview_records DROP COLUMN accepted_at" },
    {
      sql: LOG_PREVIEW_SCHEMA.find((sql) =>
        sql.startsWith("CREATE VIEW log_accepted_records"),
      )!,
    },
    { sql: `PRAGMA user_version = ${MIGRATIONS.length - 1}` },
  ]);
  const upgraded = await reader.restart();
  expect(
    (
      await upgraded.sync.ownerRecords.listRecords({
        connectionId: CONNECTION_ID,
        stream: "s0",
      })
    ).records,
  ).toEqual([
    expect.objectContaining({
      recordKey: "held",
      confirmation: "provisional",
      acceptedAt: "1970-01-01T00:00:02.000Z",
    }),
    expect.objectContaining({
      recordKey: "row",
      confirmation: "finalized",
      acceptedAt: null,
    }),
  ]);
});

it("recovers a lost reply over reopen and promotes the original attempt once on both devices", async () => {
  const w = await world({ streams: 1 });
  const attempts = new Map<number, StreamLogAttempt>();
  const sent: StreamLogAttempt[] = [];
  const state = { finalizedThrough: 0 };
  const evidence = fixtureEvidence(w, state, attempts);
  const writer = await w.device("writer", {
    dbFile: tempDbFile(),
    replication: {
      ...evidence,
      writer: {
        async canSubmit() {
          return true;
        },
        async submit(attempt) {
          sent.push(attempt);
          attempts.set(attempt.position, attempt);
          for (const row of attempt.request.rows)
            w.gateway.write(row.scope, row);
          throw new AmbiguousRegistryReplyError("reply lost after acceptance");
        },
      },
    },
  });
  const reader = await w.device("reader", { replication: evidence });
  const row = { connectionId: CONNECTION_ID, stream: "s0", recordKey: "row" };
  await writer.run("seed", [{ stream: "s0", id: "row", v: 1 }]);
  expect(await writer.sync.ownerRecords.getRecord(row)).toMatchObject({
    confirmation: "local",
  });
  await writer.sync.publishRun("seed");
  expect(sent).toHaveLength(1);
  expect(await writer.position()).toBe(0);
  expect(await writer.sync.query.getRecord(row)).toBeNull();

  await reader.sync.apply();
  expect(await reader.position()).toBe(0);
  expect(await reader.sync.ownerRecords.getRecord(row)).toMatchObject({
    confirmation: "provisional",
  });
  expect(await reader.sync.query.getRecord(row)).toBeNull();
  const complete = await reader.sync.recordsForSource({
    instance: "grant-instance",
    stream: "s0",
    primaryKey: ["id"],
    connector: "fixture",
    sourceId: "https://registry.pdpp.dev/sources/fixture",
  });
  expect(complete).toBeDefined();
  expect(
    await complete!(async ({ recordQuery }) =>
      recordQuery.getRecord({
        connectionId: "grant-instance",
        stream: "s0",
        recordKey: "row",
      }),
    ),
  ).toMatchObject({ body: '{"id":"row","v":1}' });

  const reopened = await writer.restart();
  await reopened.sync.publishRun("seed");
  expect(sent).toHaveLength(1);
  expect(await reopened.db.query("SELECT 1 FROM log_attempts")).toHaveLength(1);

  state.finalizedThrough = 1;
  await reopened.sync.publishRun("seed");
  await reader.sync.apply();
  await reader.sync.apply();
  expect(await reopened.db.query("SELECT 1 FROM log_attempts")).toHaveLength(0);
  expect(await reader.sync.query.getRecord(row)).toMatchObject({
    body: '{"id":"row","v":1}',
  });
  expect(await reopened.sync.query.getRecord(row)).toMatchObject({
    body: '{"id":"row","v":1}',
  });
  expect(await reader.sync.ownerRecords.getRecord(row)).toMatchObject({
    confirmation: "finalized",
  });
  expect(await reader.db.query("SELECT 1 FROM log_final_changes")).toHaveLength(
    1,
  );
  expect(
    await reader.db.query("SELECT 1 FROM log_preview_segments"),
  ).toHaveLength(0);
});

it("keeps durable owner suppression when a deleted preview is replayed and finalized", async () => {
  const w = await world({ streams: 1 });
  const state = { finalizedThrough: 0 };
  const sender = await w.device("sender");
  const reader = await w.device("reader", {
    replication: fixtureEvidence(w, state),
  });
  const row = { connectionId: CONNECTION_ID, stream: "s0", recordKey: "row" };
  await sender.run("seed", [{ stream: "s0", id: "row", v: 1 }]);
  await sender.cycle();
  await reader.sync.apply();
  expect(await reader.sync.ownerRecords.getRecord(row)).toMatchObject({
    confirmation: "provisional",
  });
  const deleteRecord = reader.sync.ownerRecordDelete(
    () => ({ connector: "fixture", namespace: "" }),
    () => "fixture",
  );
  const deleted = await deleteRecord({
    instance: "test",
    stream: "s0",
    recordKey: "row",
  });
  expect(deleted.kind, JSON.stringify(deleted)).toBe("deleted");
  await reader.sync.apply();
  expect(await reader.sync.ownerRecords.getRecord(row)).toBeNull();
  state.finalizedThrough = 1;
  await reader.sync.apply();
  expect(await reader.position()).toBe(1);
  expect(await reader.sync.ownerRecords.getRecord(row)).toBeNull();
  expect(await reader.sync.query.getRecord(row)).toBeNull();
});

it("rolls back preview installation and final promotion when their SQLite commits fail", async () => {
  const w = await world({ streams: 1 });
  const state = { finalizedThrough: 0 };
  let fail: "preview" | "final" | undefined = "preview";
  const sender = await w.device("sender");
  const reader = await w.device("reader", {
    replication: fixtureEvidence(w, state),
    async batch(statements, commit) {
      const target =
        fail === "preview"
          ? "INSERT INTO log_preview_segments"
          : fail === "final"
            ? "INSERT OR REPLACE INTO log_final_slots"
            : undefined;
      if (target && statements.some(({ sql }) => sql.startsWith(target)))
        return commit([
          ...statements,
          { sql: "SELECT fail_this_transaction()" },
        ]);
      return commit(statements);
    },
  });
  const row = { connectionId: CONNECTION_ID, stream: "s0", recordKey: "row" };
  await sender.run("seed", [{ stream: "s0", id: "row", v: 1 }]);
  await sender.cycle();
  await expect(reader.sync.apply()).rejects.toThrow("fail_this_transaction");
  expect(await reader.sync.ownerRecords.getRecord(row)).toBeNull();
  expect(
    await reader.db.query("SELECT 1 FROM log_preview_segments"),
  ).toHaveLength(0);

  fail = undefined;
  await reader.sync.apply();
  expect(await reader.sync.ownerRecords.getRecord(row)).toMatchObject({
    confirmation: "provisional",
  });
  state.finalizedThrough = 1;
  fail = "final";
  await expect(reader.sync.apply()).rejects.toThrow("fail_this_transaction");
  expect(await reader.position()).toBe(0);
  expect(await reader.sync.query.getRecord(row)).toBeNull();
  expect(await reader.db.query("SELECT 1 FROM log_final_changes")).toHaveLength(
    0,
  );
  expect(await reader.sync.ownerRecords.getRecord(row)).toMatchObject({
    confirmation: "provisional",
  });

  fail = undefined;
  await reader.sync.apply();
  expect(await reader.position()).toBe(1);
  expect(await reader.sync.query.getRecord(row)).toMatchObject({
    body: '{"id":"row","v":1}',
  });
  expect(await reader.db.query("SELECT 1 FROM log_final_changes")).toHaveLength(
    1,
  );
  expect(
    await reader.db.query("SELECT 1 FROM log_preview_segments"),
  ).toHaveLength(0);
});

it("lets another authorized device revive the verified identical accepted group", async () => {
  const w = await world({ streams: 1 });
  const state = { finalizedThrough: 0 };
  const attempts = new Map<number, StreamLogAttempt>();
  let revived: StreamLogAttempt | undefined;
  const evidence = fixtureEvidence(w, state, attempts);
  const original = await w.device("original", {
    replication: {
      ...evidence,
      writer: {
        async canSubmit() {
          return true;
        },
        async submit(attempt) {
          attempts.set(attempt.position, attempt);
          for (const row of attempt.request.rows)
            w.gateway.write(row.scope, row);
        },
      },
    },
  });
  const peer = await w.device("peer", {
    replication: {
      ...evidence,
      async readSlot(slot, id) {
        const read = await evidence.readSlot(slot);
        return read.kind === "receipt" &&
          id === read.receipt.attemptId &&
          !read.receipt.disposition
          ? { ...read, retryable: true }
          : read;
      },
      writer: {
        async canSubmit() {
          return true;
        },
        async recoverHeldGroup(receipt) {
          const attempt = attempts.get(receipt.position)!;
          return {
            attempt,
            objects: (async function* () {
              for (const key of w.innerBlobs.keys()) {
                if (key.startsWith(LOG + "/"))
                  yield {
                    name: key.slice(LOG.length + 1),
                    sealed: (await w.innerBlobs.get(key))!,
                  };
              }
            })(),
          };
        },
        async submit(attempt) {
          revived = attempt;
        },
      },
    },
  });
  await original.run("seed", [{ stream: "s0", id: "row", v: 1 }]);
  await original.sync.publishRun("seed");
  await peer.sync.apply();
  const accepted = attempts.get(1)!;
  expect(await peer.sync.reviveReplication(accepted, accepted.attemptId)).toBe(
    true,
  );
  expect(revived).toEqual(accepted);
  expect(await peer.position()).toBe(0);
  state.finalizedThrough = 1;
  await peer.sync.apply();
  expect(await peer.position()).toBe(1);
});

it("keeps a preview during settlement delay and withdraws it after the writer is revoked", async () => {
  const w = await world({ streams: 1 });
  const state = { finalizedThrough: 0, revoked: false };
  const sender = await w.device("sender");
  const reader = await w.device("reader", {
    replication: fixtureEvidence(w, state),
  });
  const row = { connectionId: CONNECTION_ID, stream: "s0", recordKey: "row" };
  await sender.run("seed", [{ stream: "s0", id: "row" }]);
  await sender.cycle();
  await reader.sync.apply();
  w.setClock(100_000_000);
  await reader.sync.apply();
  expect(await reader.sync.ownerRecords.getRecord(row)).toMatchObject({
    confirmation: "provisional",
  });
  state.revoked = true;
  expect(await reader.sync.ownerRecords.getRecord(row)).toBeNull();
  await reader.sync.apply();
  expect(
    await reader.db.query("SELECT 1 FROM log_preview_segments"),
  ).toHaveLength(0);
  expect(await reader.position()).toBe(0);
});

it("resends identical sealed bytes after exact absence is proven following restart", async () => {
  const w = await world({ streams: 1 });
  const attempts = new Map<number, StreamLogAttempt>();
  const observations: string[] = [];
  const submitted: { attempt: StreamLogAttempt; sealed: Uint8Array }[] = [];
  let accept = false;
  const evidence = fixtureEvidence(w, { finalizedThrough: 0 }, attempts);
  const device = await w.device("writer", {
    dbFile: tempDbFile(),
    replication: {
      ...evidence,
      async readSlot(slot, id) {
        if (id) observations.push(id);
        if (submitted.length && !accept) return { kind: "unknown" };
        return evidence.readSlot(slot);
      },
      writer: {
        async canSubmit() {
          return true;
        },
        async submit(attempt) {
          const metadata = attempt.request.rows.find(
            (row) => row.scope === LOG,
          )?.metadata;
          if (metadata?.v !== 3) throw new Error("missing ciphertext metadata");
          const key = `${LOG}/${metadata.cipherSha256.slice(2)}`;
          submitted.push({ attempt, sealed: (await w.innerBlobs.get(key))! });
          if (!accept)
            throw new AmbiguousRegistryReplyError(
              "connection lost before acceptance",
            );
          attempts.set(attempt.position, attempt);
          for (const row of attempt.request.rows)
            w.gateway.write(row.scope, row);
        },
      },
    },
  });
  await device.run("first", [{ stream: "s0", id: "row", v: 1 }]);
  await device.sync.publishRun("first");
  expect(submitted).toHaveLength(1);
  expect(w.gateway.rowsOf(LOG)).toBe(0);
  const first = submitted[0]!;
  await device.run("second", [{ stream: "s0", id: "other", v: 2 }]);
  const reopened = await device.restart();
  accept = true;
  await reopened.sync.publishRun("first");
  expect(submitted).toEqual([first, first]);
  expect(new Set(observations)).toEqual(new Set([first.attempt.attemptId]));
  expect(w.gateway.rowsOf(LOG)).toBe(1);
});

it("sends nothing when SQLite rejects the attempt custody commit", async () => {
  const w = await world({ streams: 1 });
  let fail = true;
  let submits = 0;
  const device = await w.device("writer", {
    replication: {
      ...fixtureEvidence(w, { finalizedThrough: 0 }),
      writer: {
        async canSubmit() {
          return true;
        },
        async submit() {
          submits++;
        },
      },
    },
    async batch(statements, commit) {
      if (
        fail &&
        statements.some(({ sql }) => sql.startsWith("INSERT INTO log_attempts"))
      )
        return commit([...statements, { sql: "SELECT fail_custody_commit()" }]);
      return commit(statements);
    },
  });
  await device.run("seed", [{ stream: "s0", id: "row" }]);
  await expect(device.sync.publishRun("seed")).rejects.toThrow(
    "fail_custody_commit",
  );
  expect(submits).toBe(0);
  expect(w.innerBlobs.keys()).toEqual([]);
  expect(await device.db.query("SELECT 1 FROM log_attempts")).toHaveLength(0);
  expect(
    await device.db.query("SELECT 1 FROM log_attempt_objects"),
  ).toHaveLength(0);

  fail = false;
  await device.sync.publishRun("seed");
  expect(submits).toBeGreaterThan(0);
  expect(await device.db.query("SELECT 1 FROM log_attempts")).toHaveLength(1);
});

it("locates a replicated head by its signed ciphertext digest and rejects substituted bytes", async () => {
  const w = await world({ streams: 1, realCiphertext: true });
  const attempts = new Map<number, StreamLogAttempt>();
  const evidence = fixtureEvidence(w, { finalizedThrough: 0 }, attempts);
  const writer = await w.device("writer", {
    replication: {
      ...evidence,
      writer: {
        async canSubmit() {
          return true;
        },
        async submit(attempt) {
          attempts.set(attempt.position, attempt);
          for (const row of attempt.request.rows)
            w.gateway.write(row.scope, row);
        },
      },
    },
  });
  await writer.run("seal", [{ stream: "s0", id: "row" }]);
  await writer.sync.publishRun("seal");
  const metadata = attempts
    .get(1)
    ?.request.rows.find((row) => row.scope === LOG)?.metadata;
  expect(metadata).toMatchObject({ v: 3, cipherSha256: /^0x[0-9a-f]{64}$/ });
  if (metadata?.v !== 3) throw new Error("missing ciphertext metadata");
  const address = `${LOG}/${metadata.cipherSha256.slice(2)}`;
  const cipher = await w.innerBlobs.get(address);
  expect(cipher?.length).toBe(metadata.sizeBytes);
  expect(isStreamAead(cipher!)).toBe(true);

  const reader = await w.device("reader", { replication: evidence });
  await reader.sync.apply();
  const row = { connectionId: CONNECTION_ID, stream: "s0", recordKey: "row" };
  expect(reader.gets).toContain(address);
  expect(await reader.sync.ownerRecords.getRecord(row)).toMatchObject({
    confirmation: "provisional",
  });

  const substitute = cipher!.slice();
  substitute[0] = substitute[0]! ^ 1;
  await w.innerBlobs.put(address, substitute);
  const cold = await w.device("cold", { replication: evidence });
  await expect(cold.sync.apply()).rejects.toThrow("ciphertext differs");
  expect(await cold.sync.ownerRecords.getRecord(row)).toBeNull();
});

it("answers an exact END query on a fresh database from verified evidence", async () => {
  const w = await world({ streams: 1 });
  const identity = {
    runId: "original",
    ownerAddress: OWNER,
    connectionId: CONNECTION_ID,
    endSha256: `0x${"12".repeat(32)}`,
  };
  let state: "published" | "absent" | "unknown" = "unknown";
  let unavailable = false;
  const cold = await w.device("cold", {
    replication: {
      ...fixtureEvidence(w, { finalizedThrough: 0 }),
      exactRunEvidence: {
        async lookupVerified() {
          if (unavailable) throw new Error("Gateway unavailable");
          return state === "unknown" ? { state } : { state, identity };
        },
      },
    },
  });
  expect(await cold.sync.intake.exactRunPublication!(identity)).toEqual({
    state: "unknown",
  });
  state = "published";
  expect(await cold.sync.intake.exactRunPublication!(identity)).toEqual({
    state,
    identity,
  });
  expect(
    await cold.sync.intake.exactRunPublication!({
      ...identity,
      endSha256: `0x${"13".repeat(32)}`,
    }),
  ).toEqual({ state: "unknown" });
  state = "absent";
  expect(await cold.sync.intake.exactRunPublication!(identity)).toEqual({
    state,
    identity,
  });
  unavailable = true;
  expect(await cold.sync.intake.exactRunPublication!(identity)).toEqual({
    state: "unknown",
  });
});

it("proves the original noncanonical END bytes from a Gateway-accepted segment on a cold database", async () => {
  const w = await world({ streams: 1, realCiphertext: true });
  const attempts = new Map<number, StreamLogAttempt>();
  const state = { finalizedThrough: 0 };
  const evidence = fixtureEvidence(w, state, attempts);
  const writer = await w.device("writer", {
    replication: {
      ...evidence,
      writer: {
        async canSubmit() {
          return true;
        },
        async submit(attempt) {
          const log = attempt.request.rows.find((row) => row.scope === LOG)!;
          const metadata = log.metadata!;
          expect(Object.keys(metadata).sort()).toEqual(
            "cipherSha256,collectedAt,maxRunStamp,runStampsDigest,scope,sizeBytes,v".split(
              ",",
            ),
          );
          const canonical = JSON.stringify(
            Object.fromEntries(
              Object.keys(metadata)
                .sort()
                .map((key) => [key, metadata[key as keyof typeof metadata]]),
            ),
          );
          expect(log.metadataHash).toBe(keccak256(stringToHex(canonical)));
          attempts.set(attempt.position, attempt);
          for (const row of attempt.request.rows)
            w.gateway.write(row.scope, row);
        },
      },
    },
  });
  await writer.begin("exact-end");
  await writer.sync.intake.batch("exact-end", {
    batch: 0,
    records: [{ stream: "s0", data: { id: "row" } }],
  });
  const end = endRequest({ lastBatch: 0, streams: ["s0"], live: ["s0"] });
  const bytes = new TextEncoder().encode(JSON.stringify(end, null, 2) + "\n");
  const identity = {
    runId: "exact-end",
    ownerAddress: OWNER,
    connectionId: CONNECTION_ID,
    endSha256: `0x${createHash("sha256").update(bytes).digest("hex")}`,
  };
  await writer.sync.intake.end("exact-end", end, bytes);
  const cold = await w.device("cold", { replication: evidence });
  expect(await cold.sync.intake.exactRunPublication!(identity)).toEqual({
    state: "unknown",
  });
  await writer.sync.publishRun("exact-end");
  expect(await cold.sync.intake.exactRunPublication!(identity)).toEqual({
    state: "published",
    identity,
  });
  expect(
    await cold.sync.intake.exactRunPublication!({
      ...identity,
      endSha256: `0x${"0".repeat(64)}`,
    }),
  ).toEqual({ state: "unknown" });
  state.finalizedThrough = 1;
  await cold.sync.apply();
  // An independently finalized receipt remains queryable from local evidence
  // after the covered ciphertext has left the live inventory's recovery tail.
  for (const key of w.innerBlobs.keys()) w.innerBlobs.delete(key);
  expect(await cold.sync.intake.exactRunPublication!(identity)).toEqual({
    state: "published",
    identity,
  });
});

it("a former leader cannot settle a replay after a new leader takes over", async () => {
  const w = await world({ streams: 1 });
  const attempts = new Map<number, StreamLogAttempt>();
  const evidence = fixtureEvidence(w, { finalizedThrough: 1 }, attempts);
  let owner = 1;
  let canSubmit = false;
  let loseDuringRead = true;
  let submissions = 0;
  const device = await w.device("writer", {
    dbFile: tempDbFile(),
    async beforeGet(key) {
      if (loseDuringRead && key.startsWith(LOG + "/")) {
        owner = 2;
        loseDuringRead = false;
      }
    },
    replication: {
      ...evidence,
      writer: {
        async canSubmit() {
          return canSubmit;
        },
        async submit(attempt) {
          submissions++;
          attempts.set(attempt.position, attempt);
          for (const row of attempt.request.rows)
            w.gateway.write(row.scope, row);
        },
      },
    },
  });
  await device.run("replay", [{ stream: "s0", id: "row" }]);
  await device.sync.publishRun("replay");
  const reopened = await device.restart();
  const assertLeader = (leader: number) => async () => {
    if (owner !== leader) throw new Error("expired writer lease");
  };
  canSubmit = true;
  await reopened.sync.drainReplicationAttempts(assertLeader(1));
  expect(submissions).toBe(1);
  expect(await reopened.db.query("SELECT 1 FROM log_attempts")).toHaveLength(1);
  expect(await reopened.db.query("SELECT 1 FROM log_final_slots")).toHaveLength(
    0,
  );
  await reopened.sync.drainReplicationAttempts(assertLeader(2));
  expect(submissions).toBe(1);
  expect(await reopened.db.query("SELECT 1 FROM log_attempts")).toHaveLength(0);
  expect(await reopened.db.query("SELECT 1 FROM log_final_slots")).toHaveLength(
    1,
  );
});

it("reopens an accepted large record and releases its staged value on finality", async () => {
  const keyPieceBudget = phoneKeyPieceBudget(32 * 1024 * 1024);
  const w = await world({ streams: 1 });
  const writer = await w.device("writer", { keyPieceBudget });
  const state = { finalizedThrough: 0 };
  const reader = await w.device("reader", {
    dbFile: tempDbFile(),
    keyPieceBudget,
    replication: fixtureEvidence(w, state),
  });
  const size = 17 * 1024 * 1024;
  await writer.run("large", [{ stream: "s0", id: "k".repeat(size) }], {
    full: false,
  });
  await writer.cycle();
  await reader.sync.apply();
  expect(await reader.position()).toBe(0);
  expect(
    await reader.db.query(
      "SELECT length(record_key) AS size FROM log_preview_records",
    ),
  ).toEqual([{ size }]);
  expect(
    await reader.db.query(
      "SELECT length(record_key) AS size FROM log_apply_payloads",
    ),
  ).toEqual([{ size }]);
  await reader.db.batch([
    { sql: "UPDATE log_apply_payloads SET process='prior-process'" },
  ]);
  const reopened = await reader.restart();
  expect(
    await reopened.db.query(
      "SELECT length(record_key) AS size FROM log_apply_payloads",
    ),
  ).toEqual([{ size }]);
  state.finalizedThrough = 1;
  await reopened.sync.apply();
  expect((await readLogState(reopened.deps, CONNECTION_ID)).position).toBe(1);
  expect(
    await reopened.db.query(
      "SELECT length(record_key) AS size FROM log_final_records",
    ),
  ).toEqual([{ size }]);
  expect(await reopened.db.query("SELECT id FROM log_apply_payloads")).toEqual(
    [],
  );
}, 60_000);
