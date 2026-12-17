import { randomBytes } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it } from "vitest";
import { createKmsRelay } from "./kms.js";
import { createRecordingSystem } from "./launcher.test-utils.js";
import { CommandFailed, type HostSystem } from "./system.js";

const seed = {
  ciphertext: randomBytes(150).toString("base64"),
  keyId: "key-of-this-test",
  region: "us-east-2",
  encryptionContext: { network: "moksha", purpose: "seed" },
};
let dir: string;
beforeEach(() => (dir = mkdtempSync(join(tmpdir(), "kms-"))));
afterEach(() => rmSync(dir, { recursive: true }));

const relayWith = (run: HostSystem["run"]) =>
  createKmsRelay({ ...createRecordingSystem().system, run }, seed, dir);

it("passes the document and the answer through unchanged", async () => {
  const document = randomBytes(5000).toString("base64");
  const sealed = randomBytes(700).toString("base64");
  let request: unknown;
  const relay = relayWith(async (command, args) => {
    expect([command, ...args.slice(0, 2)]).toEqual(["aws", "kms", "decrypt"]);
    const path = args[args.indexOf("--cli-input-json") + 1]!;
    request = JSON.parse(readFileSync(path.slice("file://".length), "utf8"));
    return JSON.stringify({ KeyId: "k", CiphertextForRecipient: sealed });
  });
  await expect(relay(document)).resolves.toBe(sealed);
  expect(request).toEqual({
    KeyId: seed.keyId,
    CiphertextBlob: seed.ciphertext,
    EncryptionContext: seed.encryptionContext,
    Recipient: {
      KeyEncryptionAlgorithm: "RSAES_OAEP_SHA_256",
      AttestationDocument: document,
    },
  });
  expect(readdirSync(dir)).toEqual([]);
});

it.each([
  [
    "An error occurred (AccessDeniedException) when calling the Decrypt operation",
    "denied",
  ],
  ["Could not connect to the endpoint URL", "unavailable"],
])("names the refusal of: %s", async (stderr, outcome) => {
  const relay = relayWith(async () => {
    throw new CommandFailed("aws", stderr);
  });
  await expect(relay("AAAA")).rejects.toMatchObject({
    code: outcome === "unavailable" ? "kms-unavailable" : "kms-refused",
    outcome,
  });
  expect(readdirSync(dir)).toEqual([]);
});

it("never returns a plain key", async () => {
  // KMS answers like this when it did not see an attestation document.
  const relay = relayWith(async () =>
    JSON.stringify({ Plaintext: "c2VlZA==" }),
  );
  await expect(relay("AAAA")).rejects.toMatchObject({
    outcome: "no-recipient-answer",
  });
});
