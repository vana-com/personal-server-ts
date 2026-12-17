import { expect, it } from "vitest";
import { createFakeDstackClient } from "../dstack/fake.js";
import { seal, unseal } from "../sealing/envelope.js";
import { sealingPath, walletPath, type UserPsId } from "./paths.js";
import { deriveEnclaveIdentity } from "./wallet.js";

const id: UserPsId = `0x${"ab".repeat(32)}`;
const epoch = 1_000_000_000;

it("keeps deriving past the front door's epoch limit", async () => {
  const client = createFakeDstackClient({ appId: "0".repeat(40) });
  expect(walletPath(id, epoch)).toMatch(/\/v1000000000$/);
  expect(sealingPath(id, epoch)).toMatch(/\/v1000000000$/);
  await expect(deriveEnclaveIdentity(client, id, epoch)).resolves.toMatchObject(
    { epoch },
  );
  const secret = new Uint8Array([1, 2, 3]);
  const envelope = await seal(client, id, epoch, secret);
  expect([...(await unseal(client, id, epoch, envelope))]).toEqual([1, 2, 3]);
});
