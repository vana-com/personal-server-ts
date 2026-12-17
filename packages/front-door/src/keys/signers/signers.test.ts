import { parseWeb3SignedHeader } from "@opendatalabs/vana-sdk/node";
import type { Address } from "viem";
import { expect, it } from "vitest";
import { createFakeKeyDeriver } from "../../testing/index.js";
import { CutoverReadRefused, signCutoverRead } from "./cutover-read.js";
import type { ReadSession } from "./session.js";
import { signStorageRead, StorageReadRefused } from "./storage-reads.js";

const owner: Address = "0x1234567890AbcdEF1234567890aBcdef12345678";
const blobs = `/v1/chains/14800/blobs/${owner.toLowerCase()}`;
const keys = createFakeKeyDeriver();
const session = (isLive = () => true): ReadSession => ({
  owner,
  chainId: 14800,
  epoch: 1,
  isLive,
});
const storage = (allowsScope: (scope: string) => boolean) => ({
  keys,
  storageUrl: "https://storage.test/path",
  allowsScope,
});
const read = (uri: string) => ({ method: "GET", uri });

it("signs a read of an allowed scope, and asks about the decoded scope", async () => {
  const asked: string[] = [];
  const { authorization } = await signStorageRead(
    storage((scope) => asked.push(scope) > 0),
    session(),
    read(`${blobs}/a%20b/c/7`),
  );
  expect(asked).toEqual(["a b/c", "a b/c"]);
  expect(parseWeb3SignedHeader(authorization).payload).toMatchObject({
    aud: "https://storage.test",
    method: "GET",
    uri: `${blobs}/a%20b/c/7`,
  });
});

it.each([
  ["a scope the session may not read", read(`${blobs}/secret/1`)],
  [
    "another owner's path",
    read(`/v1/chains/14800/blobs/0x${"22".repeat(20)}/ok/1`),
  ],
  ["a body that names an owner", { ...read(`${blobs}/ok/1`), owner }],
])("refuses %s", async (_name, body) => {
  await expect(
    signStorageRead(
      storage((scope) => scope === "ok"),
      session(),
      body,
    ),
  ).rejects.toBeInstanceOf(StorageReadRefused);
});

it("releases nothing for a session that ended while it signed", async () => {
  const ended = session(() => false);
  await expect(
    signStorageRead(
      storage(() => true),
      ended,
      read(`${blobs}/ok/1`),
    ),
  ).rejects.toBeInstanceOf(StorageReadRefused);
  await expect(
    signCutoverRead({ keys, gatewayUrl: "https://gateway.test" }, ended),
  ).rejects.toBeInstanceOf(CutoverReadRefused);
});

it("releases nothing when the scope was withdrawn while it signed", async () => {
  let allowed = true;
  const withdrawing = {
    ...storage(() => allowed),
    keys: {
      deriveKey: (path: string, purpose: string) => {
        allowed = false;
        return keys.deriveKey(path, purpose);
      },
    },
  };
  await expect(
    signStorageRead(withdrawing, session(), read(`${blobs}/ok/1`)),
  ).rejects.toBeInstanceOf(StorageReadRefused);
});
