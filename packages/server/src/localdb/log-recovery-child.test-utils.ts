/** Child-process fixture for log-recovery.test.ts. */
import { createHash, randomBytes } from "node:crypto";
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import type {
  StreamLogAttempt,
  StreamLogReplicationEvidence,
} from "../../../core/src/localdb/log-replication-evidence.js";
import {
  closeWorldDrivers,
  LOG,
  OWNER,
  world,
} from "./log-world.test-utils.js";

const [dbFile, boundary] = process.argv.slice(2);
if (!dbFile || !boundary) throw new Error("missing crash fixture arguments");
const path = (name: string) => join(dirname(dbFile), name);
const read = <T>(name: string): T =>
  JSON.parse(readFileSync(path(name), "utf8")) as T;
const write = (name: string, value: unknown) =>
  writeFileSync(path(name), JSON.stringify(value));
async function cut(point: string): Promise<void> {
  if (boundary !== point) return;
  process.send?.({ point });
  await new Promise<never>(() => {
    setInterval(() => {}, 60_000);
  });
}
const blobFile = (key: string) => path(`object-${encodeURIComponent(key)}`);
let put = 0;
let finalized = false;
const w = await world({
  streams: 1,
  realCiphertext: true,
  opSalt: `-${boundary}`,
  blobStore: {
    async put(key, bytes) {
      if (put > 0 && boundary === `put-${put}`)
        await new Promise<never>(() => {});
      const name = blobFile(key);
      if (existsSync(name)) {
        if (!readFileSync(name).equals(bytes))
          throw new Error("PUT changed immutable bytes");
      } else {
        writeFileSync(name, bytes);
      }
      await cut(`put-${++put}`);
    },
    async get(key) {
      return existsSync(blobFile(key)) ? readFileSync(blobFile(key)) : null;
    },
    async exists(key) {
      return existsSync(blobFile(key));
    },
    keys() {
      return readdirSync(dirname(dbFile))
        .filter((file) => file.startsWith("object-"))
        .map((file) => decodeURIComponent(file.slice("object-".length)));
    },
    delete() {
      throw new Error("fixture never erases");
    },
  },
});
const acceptedFile = "accepted.json";
function restore(attempt: StreamLogAttempt) {
  for (const row of attempt.request.rows) w.gateway.write(row.scope, row);
}
if (existsSync(path(acceptedFile)))
  restore(read<StreamLogAttempt>(acceptedFile));
const evidence: StreamLogReplicationEvidence = {
  environment: "test",
  async readHead() {
    return { kind: "unknown" };
  },
  async readSlot({ position }) {
    if (!existsSync(path(acceptedFile))) return { kind: "absent" };
    const attempt = read<StreamLogAttempt>(acceptedFile);
    if (position !== attempt.position) return { kind: "absent" };
    return {
      kind: "receipt",
      metadata: attempt.request.rows.find((row) => row.scope === LOG)?.metadata,
      receipt: {
        ...attempt,
        owner: OWNER,
        environment: "test",
        writer: OWNER,
        acceptedAt: 1_000,
        predecessor: null,
        members: attempt.request.rows.map((row) => ({
          scope: row.scope,
          position: Number(row.expectedVersion),
          dataHash: row.dataHash,
          metadataHash: row.metadataHash,
        })),
        signature: "signed",
        ...(finalized && {
          disposition: {
            kind: "finalized" as const,
            block: { number: 1, hash: "0x01" },
            signature: "final",
          },
        }),
      },
    };
  },
  async verifyReceipt(receipt) {
    return receipt.signature === "signed";
  },
  async verifyFinality(receipt) {
    return receipt.disposition?.signature === "final";
  },
  async writerAuthority() {
    return "current";
  },
  writer: {
    async canSubmit() {
      return true;
    },
    async submit(attempt) {
      if (JSON.stringify(attempt) !== JSON.stringify(read("prepared.json")))
        throw new Error("recovery changed the signed request");
      if (!existsSync(path(acceptedFile))) {
        write(acceptedFile, attempt);
        restore(attempt);
      }
      await cut("cas");
    },
  },
};
const device = await w.device("writer", {
  dbFile,
  replication: evidence,
  async beforeGet() {
    await cut("reply");
  },
  async batch(statements, commit) {
    if (
      boundary !== "resume" &&
      statements.some(({ sql }) => sql.startsWith("INSERT INTO log_attempts"))
    ) {
      const request = statements.find(({ sql }) =>
        sql.startsWith("INSERT INTO log_attempts"),
      )!;
      const result = await commit(statements);
      write("prepared.json", JSON.parse(String(request.params?.[1])));
      await cut("prepare");
      return result;
    }
    return commit(statements);
  },
});
if (boundary !== "resume") {
  const data = randomBytes(1024 * 1024 + 17);
  const hash = createHash("sha256").update(data).digest("hex");
  await device.run(
    "original",
    [{ stream: "s0", id: "row", blobId: `sha256:${hash}` }],
    {
      blob: { hash, bytes: data },
    },
  );
  await device.sync.publishRun("original");
  throw new Error(`never reached ${boundary}`);
}
const attemptBefore = await device.db.query(
  "SELECT attempt,integrity FROM log_attempts",
);
const synchronous = await device.db.query("PRAGMA synchronous");
await device.cycle();
const pending = await device.db.query(
  "SELECT attempt,integrity FROM log_attempts",
);
finalized = true;
await device.cycle();
const settled = await device.db.query("SELECT attempt FROM log_attempts");
const floor = await device.position();
write("proof.json", { attemptBefore, pending, settled, floor, synchronous });
await closeWorldDrivers();
process.disconnect?.();
