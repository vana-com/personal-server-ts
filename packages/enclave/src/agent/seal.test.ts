import {
  DRK_SEALED_ENVELOPE_VERSION,
  MASTER_KEY_MESSAGE as SDK_MASTER_KEY_MESSAGE,
  NodeECIESProvider,
  buildDrkDelivery,
  drkId,
  encryptDrkDelivery,
  generateDrk,
  recoverServerOwner,
  wrapCapsule,
  serializeECIES,
  type DrkDelivery,
} from "@opendatalabs/vana-sdk/node";
import {
  MASTER_SIGNATURE_DELIVERY_MAX_AGE_SECONDS,
  MASTER_SIGNATURE_DELIVERY_VERSION,
  type MasterSignatureDelivery,
} from "@opendatalabs/vana-sdk/protocol/identity";
import {
  hexToBytes,
  keccak256,
  sha256,
  toBytes,
  toHex,
  type Address,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { createFakeDstackClient } from "../dstack/fake.js";
import { buildEvidence } from "./evidence.js";
import { SEALING_PURPOSE, userPsId } from "../identity/paths.js";
import { deriveEnclaveIdentity } from "../identity/wallet.js";
import { unseal } from "../sealing/envelope.js";
import {
  CapsuleInvalid,
  DeliveryInvalid,
  EnclaveAddressMismatch,
  EnvelopeVersionMismatch,
  EpochRetired,
  OwnerMismatch,
  StaleDelivery,
} from "./errors.js";
import { MASTER_KEY_MESSAGE, sealDelivery } from "./seal.js";
import type { SealRequestBody } from "./types.js";

const CHAIN_ID = 14_800;
const EPOCH = 2;
const FAKE_APP_ID = "0000000000000000000000000000000000000002";
const MAC_FLIP_MASK = 1;

function owner(label: string) {
  return privateKeyToAccount(keccak256(toBytes(`enclave-agent-test:${label}`)));
}

async function fixture(
  label = "owner",
  overrides: Partial<MasterSignatureDelivery> = {},
): Promise<{
  client: ReturnType<typeof createFakeDstackClient>;
  delivery: MasterSignatureDelivery;
  request: SealRequestBody;
  signature: `0x${string}`;
}> {
  const client = createFakeDstackClient({ appId: FAKE_APP_ID });
  const ownerAccount = owner(label);
  const id = userPsId(CHAIN_ID, ownerAccount.address);
  const identity = await deriveEnclaveIdentity(client, id, EPOCH);
  const signature = await ownerAccount.signMessage({
    message: SDK_MASTER_KEY_MESSAGE,
  });
  const delivery: MasterSignatureDelivery = {
    v: MASTER_SIGNATURE_DELIVERY_VERSION,
    userPsId: id,
    epoch: EPOCH,
    enclaveAddress: identity.address,
    ownerAddress: ownerAccount.address,
    masterSignature: signature,
    issuedAt: Math.floor(Date.now() / 1000),
    ...overrides,
  };
  const provider = new NodeECIESProvider();
  const encrypted = await provider.encrypt(
    toBytes(identity.publicKey),
    new TextEncoder().encode(JSON.stringify(delivery)),
  );
  const ciphertext = `0x${serializeECIES(encrypted)}` as const;

  return {
    client,
    delivery,
    signature,
    request: {
      ownerAddress: ownerAccount.address,
      chainId: CHAIN_ID,
      epoch: EPOCH,
      enclaveAddress: identity.address,
      ciphertext,
    },
  };
}

/** The capsule of `drk`: the 65 bytes of `signature65` sealed under it. */
async function capsuleOf(
  ownerAddress: Address,
  drk: Uint8Array,
  signature65: Uint8Array,
): Promise<{ nonce: string; ct: string }> {
  const wrap = await wrapCapsule({
    owner: ownerAddress,
    drkId: drkId(drk),
    drk,
    signature65,
  });
  return { nonce: wrap.nonce, ct: wrap.ct };
}

async function drkFixture(
  label = "owner",
  overrides: Partial<DrkDelivery> = {},
  options: { capsuleSignature?: Uint8Array } = {},
): Promise<{
  client: ReturnType<typeof createFakeDstackClient>;
  drk: Uint8Array;
  capsule: { nonce: string; ct: string };
  request: SealRequestBody;
}> {
  const client = createFakeDstackClient({ appId: FAKE_APP_ID });
  const ownerAccount = owner(label);
  const evidence = await buildEvidence(client, {
    ownerAddress: ownerAccount.address,
    chainId: CHAIN_ID,
    epoch: EPOCH,
  });
  const drk = generateDrk();
  // By default the capsule holds the owner's own master-key signature.
  const capsule = await capsuleOf(
    ownerAccount.address,
    drk,
    options.capsuleSignature ??
      hexToBytes(
        await ownerAccount.signMessage({ message: SDK_MASTER_KEY_MESSAGE }),
      ),
  );
  const delivery = {
    ...buildDrkDelivery(evidence, { drk, streamRoot: "drk", capsule }),
    ...overrides,
  };
  const ciphertext = await encryptDrkDelivery(
    delivery,
    evidence.publicKey,
    new NodeECIESProvider(),
  );

  return {
    client,
    drk,
    capsule,
    request: {
      ownerAddress: ownerAccount.address,
      chainId: CHAIN_ID,
      epoch: EPOCH,
      enclaveAddress: evidence.address,
      ciphertext,
      envelopeVersion: DRK_SEALED_ENVELOPE_VERSION,
      // The gateway always binds a v2 delivery to its signer.
      boundSigner: ownerAccount.address.toLowerCase() as Address,
    },
  };
}

describe("sealDelivery v2 (DrkDelivery)", () => {
  it("seals the DRK secret under the drk path and hashes the raw ciphertext", async () => {
    const { client, drk, capsule, request } = await drkFixture();
    const id = userPsId(CHAIN_ID, request.ownerAddress);

    const result = await sealDelivery(client, request);
    const secret = await unseal(
      client,
      id,
      EPOCH,
      result.envelope,
      DRK_SEALED_ENVELOPE_VERSION,
    );

    expect(JSON.parse(new TextDecoder().decode(secret))).toEqual({
      drk: toHex(drk),
      drkId: drkId(drk),
      ownerAddress: request.ownerAddress,
      streamRoot: "drk",
      capsule,
    });
    expect(result.envelope.v).toBe(1);
    expect(result.secretHash).toBe(sha256(request.ciphertext));
    await expect(unseal(client, id, EPOCH, result.envelope)).rejects.toThrow();
  });

  it("seals a delivery without a capsule", async () => {
    const { client, request } = await drkFixture("owner", {
      capsule: undefined,
    });
    const result = await sealDelivery(client, request);
    const secret = JSON.parse(
      new TextDecoder().decode(
        await unseal(
          client,
          userPsId(CHAIN_ID, request.ownerAddress),
          EPOCH,
          result.envelope,
          DRK_SEALED_ENVELOPE_VERSION,
        ),
      ),
    ) as Record<string, unknown>;

    expect(secret).not.toHaveProperty("capsule");
  });

  it("rejects a v2 delivery without a bound signer", async () => {
    // A v2 delivery carries no owner proof in-band, unlike a v1 signature.
    const { client, request } = await drkFixture();
    const { boundSigner: _omitted, ...unbound } = request;

    await expect(sealDelivery(client, unbound)).rejects.toBeInstanceOf(
      OwnerMismatch,
    );
  });

  it("rejects a capsule holding another wallet's master-key signature", async () => {
    const other = await owner("capsule-other").signMessage({
      message: SDK_MASTER_KEY_MESSAGE,
    });
    const { client, request } = await drkFixture(
      "owner",
      {},
      { capsuleSignature: hexToBytes(other) },
    );

    await expect(sealDelivery(client, request)).rejects.toBeInstanceOf(
      CapsuleInvalid,
    );
  });

  it("rejects a capsule holding 65 random bytes", async () => {
    const { client, request } = await drkFixture(
      "owner",
      {},
      { capsuleSignature: new Uint8Array(65).fill(0x42) },
    );

    await expect(sealDelivery(client, request)).rejects.toBeInstanceOf(
      CapsuleInvalid,
    );
  });

  it("rejects a capsule that does not open under the delivered DRK", async () => {
    const { client, request } = await drkFixture("owner", {
      capsule: { nonce: "a1a2a3a4a5a6a7a8a9aaabac", ct: "ab".repeat(81) },
    });

    await expect(sealDelivery(client, request)).rejects.toBeInstanceOf(
      CapsuleInvalid,
    );
  });

  it("rejects a legacy-v1 stream root delivered without a capsule", async () => {
    const { client, request } = await drkFixture("owner", {
      streamRoot: "legacy-v1",
      capsule: undefined,
    });

    await expect(sealDelivery(client, request)).rejects.toBeInstanceOf(
      DeliveryInvalid,
    );
  });

  it("rejects a delivery ownerAddress that differs from the request owner", async () => {
    const { client, request } = await drkFixture("owner", {
      ownerAddress: owner("other-drk-owner").address,
    });

    await expect(sealDelivery(client, request)).rejects.toBeInstanceOf(
      OwnerMismatch,
    );
  });

  it("rejects a delivery whose owner differs from the bound signer", async () => {
    const { client, request } = await drkFixture();

    await expect(
      sealDelivery(client, {
        ...request,
        boundSigner: owner("bound-other").address.toLowerCase() as Address,
      }),
    ).rejects.toBeInstanceOf(OwnerMismatch);
  });

  it("rejects a drkId that does not name the DRK", async () => {
    const { client, request } = await drkFixture("owner", {
      drkId: "0".repeat(32),
    });

    await expect(sealDelivery(client, request)).rejects.toBeInstanceOf(
      DeliveryInvalid,
    );
  });

  it("rejects a delivery whose DRK does not hash to its drkId", async () => {
    const { client, request } = await drkFixture("owner", {
      drk: `0x${"07".repeat(32)}`,
    });

    await expect(sealDelivery(client, request)).rejects.toBeInstanceOf(
      DeliveryInvalid,
    );
  });

  it("rejects a v2 delivery submitted as envelopeVersion 1 or without one", async () => {
    const { client, request } = await drkFixture();

    await expect(
      sealDelivery(client, { ...request, envelopeVersion: 1 }),
    ).rejects.toBeInstanceOf(EnvelopeVersionMismatch);
    const { envelopeVersion: _omitted, ...unversioned } = request;
    await expect(sealDelivery(client, unversioned)).rejects.toBeInstanceOf(
      EnvelopeVersionMismatch,
    );
  });

  it("rejects a v1 delivery submitted as envelopeVersion 2", async () => {
    const { client, request } = await fixture();

    await expect(
      sealDelivery(client, { ...request, envelopeVersion: 2 }),
    ).rejects.toBeInstanceOf(EnvelopeVersionMismatch);
  });

  it("rejects a stale v2 delivery", async () => {
    const { client, request } = await drkFixture("owner", {
      issuedAt:
        Math.floor(Date.now() / 1000) -
        (MASTER_SIGNATURE_DELIVERY_MAX_AGE_SECONDS + 1),
    });

    await expect(sealDelivery(client, request)).rejects.toBeInstanceOf(
      StaleDelivery,
    );
  });

  it("rejects a v2 delivery for another epoch", async () => {
    const { client, request } = await drkFixture("owner", {
      epoch: EPOCH + 1,
    });

    await expect(sealDelivery(client, request)).rejects.toBeInstanceOf(
      DeliveryInvalid,
    );
  });

  it("refuses a delivery whose drkId differs from the gateway's forwarded drkId and seals nothing", async () => {
    // The gateway checked the forwarded drkId against the signed key_state
    // record; a delivery of another DRK labelled with it must not seal.
    const { client, request } = await drkFixture();
    const sealingPurposes: string[] = [];
    const deriveKey = client.deriveKey.bind(client);
    client.deriveKey = (path, purpose) => {
      sealingPurposes.push(purpose);
      return deriveKey(path, purpose);
    };

    await expect(
      sealDelivery(client, { ...request, drkId: drkId(generateDrk()) }),
    ).rejects.toBeInstanceOf(DeliveryInvalid);
    expect(sealingPurposes).not.toContain(SEALING_PURPOSE);
  });

  it("seals a delivery whose drkId equals the forwarded drkId", async () => {
    const { client, drk, request } = await drkFixture();
    const result = await sealDelivery(client, {
      ...request,
      drkId: drkId(drk),
    });
    const secret = JSON.parse(
      new TextDecoder().decode(
        await unseal(
          client,
          userPsId(CHAIN_ID, request.ownerAddress),
          EPOCH,
          result.envelope,
          DRK_SEALED_ENVELOPE_VERSION,
        ),
      ),
    ) as Record<string, unknown>;

    expect(secret.drkId).toBe(drkId(drk));
  });

  it("seals a v2 delivery without a forwarded drkId (older gateways)", async () => {
    const { client, request } = await drkFixture();

    expect(request).not.toHaveProperty("drkId");
    await expect(sealDelivery(client, request)).resolves.toHaveProperty(
      "envelope",
    );
  });
});

describe("sealDelivery", () => {
  it("decrypts SDK ECIES and seals the owner signature", async () => {
    const { client, request, signature } = await fixture();

    expect(await recoverServerOwner(signature)).toBe(request.ownerAddress);
    const result = await sealDelivery(client, request);
    const recovered = await unseal(
      client,
      userPsId(CHAIN_ID, request.ownerAddress),
      EPOCH,
      result.envelope,
    );

    expect(toHex(recovered)).toBe(signature);
    expect(result.secretHash).toBe(sha256(request.ciphertext));
  });

  it("rejects a signature from the wrong owner", async () => {
    const other = owner("other");
    const signature = await other.signMessage({ message: MASTER_KEY_MESSAGE });
    const { client, request } = await fixture("owner", {
      masterSignature: signature,
    });

    await expect(sealDelivery(client, request)).rejects.toBeInstanceOf(
      OwnerMismatch,
    );
  });

  it("rejects an ownerAddress that differs from the request", async () => {
    const { client, request } = await fixture("owner", {
      ownerAddress: owner("other-delivery-owner").address,
    });

    await expect(sealDelivery(client, request)).rejects.toBeInstanceOf(
      OwnerMismatch,
    );
  });

  it("rejects a v1 delivery whose recovered owner differs from the bound signer", async () => {
    const { client, request } = await fixture();

    await expect(
      sealDelivery(client, {
        ...request,
        boundSigner: owner("bound-other-v1").address.toLowerCase() as Address,
      }),
    ).rejects.toBeInstanceOf(OwnerMismatch);
  });

  it("leaves v1 unchanged without a bound signer and accepts a matching one", async () => {
    const { client, request, signature } = await fixture();
    const id = userPsId(CHAIN_ID, request.ownerAddress);

    const unbound = await sealDelivery(client, request);
    const bound = await sealDelivery(client, {
      ...request,
      boundSigner: request.ownerAddress.toLowerCase() as Address,
    });

    for (const result of [unbound, bound]) {
      expect(toHex(await unseal(client, id, EPOCH, result.envelope))).toBe(
        signature,
      );
      expect(result.secretHash).toBe(sha256(request.ciphertext));
    }
  });

  it("ignores a forwarded drkId on a v1 delivery", async () => {
    const { client, request, signature } = await fixture();
    const result = await sealDelivery(client, {
      ...request,
      drkId: drkId(generateDrk()),
    });

    expect(
      toHex(
        await unseal(
          client,
          userPsId(CHAIN_ID, request.ownerAddress),
          EPOCH,
          result.envelope,
        ),
      ),
    ).toBe(signature);
  });

  it("rejects a retired epoch", async () => {
    const { client, request } = await fixture();

    await expect(
      sealDelivery(client, { ...request, minEpoch: EPOCH + 1 }),
    ).rejects.toBeInstanceOf(EpochRetired);
  });

  it("rejects a delivery older than the SDK maximum age", async () => {
    const { client, request } = await fixture("owner", {
      issuedAt:
        Math.floor(Date.now() / 1000) -
        (MASTER_SIGNATURE_DELIVERY_MAX_AGE_SECONDS + 1),
    });

    await expect(sealDelivery(client, request)).rejects.toBeInstanceOf(
      StaleDelivery,
    );
  });

  it("rejects an enclave address mismatch", async () => {
    const { client, request } = await fixture();

    await expect(
      sealDelivery(client, {
        ...request,
        enclaveAddress: owner("not-enclave").address,
      }),
    ).rejects.toBeInstanceOf(EnclaveAddressMismatch);
  });

  it("rejects a userPsId mismatch inside the delivery", async () => {
    const { client, request } = await fixture("owner", {
      userPsId: keccak256(toBytes("wrong-user")),
    });

    await expect(sealDelivery(client, request)).rejects.toBeInstanceOf(
      DeliveryInvalid,
    );
  });

  it("rejects the wrong delivery version", async () => {
    const { client, request } = await fixture("owner", {
      v: "wrong" as typeof MASTER_SIGNATURE_DELIVERY_VERSION,
    });

    await expect(sealDelivery(client, request)).rejects.toBeInstanceOf(
      DeliveryInvalid,
    );
  });

  it("rejects garbage ciphertext", async () => {
    const { client, request } = await fixture();

    await expect(
      sealDelivery(client, { ...request, ciphertext: toHex(toBytes("bad")) }),
    ).rejects.toBeInstanceOf(DeliveryInvalid);
  });

  it("rejects a ciphertext with a tampered MAC", async () => {
    const { client, request } = await fixture();
    const ciphertext = hexToBytes(request.ciphertext);
    ciphertext[ciphertext.length - 1] ^= MAC_FLIP_MASK;

    await expect(
      sealDelivery(client, { ...request, ciphertext: toHex(ciphertext) }),
    ).rejects.toBeInstanceOf(DeliveryInvalid);
  });

  it("rejects a delivery encrypted to another identity", async () => {
    const { client, delivery, request } = await fixture();
    const otherOwner = owner("other-identity");
    const otherId = userPsId(CHAIN_ID, otherOwner.address);
    const otherIdentity = await deriveEnclaveIdentity(client, otherId, EPOCH);
    const encrypted = await new NodeECIESProvider().encrypt(
      toBytes(otherIdentity.publicKey),
      new TextEncoder().encode(JSON.stringify(delivery)),
    );

    await expect(
      sealDelivery(client, {
        ...request,
        ciphertext: `0x${serializeECIES(encrypted)}`,
      }),
    ).rejects.toBeInstanceOf(DeliveryInvalid);
  });

  it("keeps the master-key message byte-compatible with the SDK", () => {
    expect(MASTER_KEY_MESSAGE).toBe(SDK_MASTER_KEY_MESSAGE);
  });
});
