import {
  createKeyring,
  deriveMasterKey,
  drkId,
  encodeFrame,
  KeyUnavailableError,
  LegacyKeyUnavailableError,
  parseObject,
} from "@opendatalabs/vana-sdk/browser";
import { createHmac, hkdfSync } from "node:crypto";
import { readFileSync } from "node:fs";
import {
  deriveKeyCheck,
  deriveNs,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { describe, expect, it } from "vitest";
import {
  createStreamSyncKeyPorts,
  StreamSyncKeyConfigError,
} from "./crypto.js";
import { sealBytes } from "./stream-aead.js";

// Anvil account #0 over "vana-master-key-v1": low s, v = 27.
const SIGNATURE =
  "0x1f5c9b3bafc291e8ea7aa4e0c5700a109e68aa2431fdbea08b49f9bf91b5c7db2aaa192de5cdf866e5f9f5f39502a66bd696a1399a537eac8ffb826c00e4e1d51b" as const;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const r = SIGNATURE.slice(2, 66);
const s = BigInt("0x" + SIGNATURE.slice(66, 130));
const V01 = `0x${r}${SIGNATURE.slice(66, 130)}00` as const;
const HIGH_S = `0x${r}${(N - s).toString(16).padStart(64, "0")}1c` as const;

const message = new TextEncoder().encode("key-check");
const DRK = Uint8Array.from({ length: 32 }, (_, i) => i);
const thrown = (run: () => unknown): unknown => {
  try {
    run();
  } catch (error) {
    return error;
  }
  throw new Error("expected a throw");
};
const drkRooted = createKeyring({ drk: DRK, streamRoot: "drk" });
const legacy = (sig: `0x${string}`) =>
  createKeyring({ legacyMasterSig: sig, streamRoot: "legacy-v1" });
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

describe("createStreamSyncKeyPorts", () => {
  it("gives one K_ns for every encoding of the owner signature", async () => {
    const [a, b, c] = await Promise.all(
      [SIGNATURE, V01, HIGH_S].map((sig) =>
        createStreamSyncKeyPorts(legacy(sig)).namespaceHmac(message),
      ),
    );
    expect(hex(b!)).toBe(hex(a!));
    expect(hex(c!)).toBe(hex(a!));
  });

  it("decrypts a part written under another encoding", async () => {
    const clear = new TextEncoder().encode("part bytes");
    const scope = "pdpp.c~.s";
    const cipher = await createStreamSyncKeyPorts(legacy(HIGH_S)).encrypt(
      scope,
      clear,
    );
    const back = await createStreamSyncKeyPorts(legacy(V01)).decrypt(
      scope,
      cipher,
    );
    expect(hex(back)).toBe(hex(clear));
  });

  it("opens both part encodings and scopes the STREAM key per scope", async () => {
    const keys = createStreamSyncKeyPorts(legacy(SIGNATURE));
    const clear = new Uint8Array(200_000).map((_, i) => i % 251);
    const stream = await keys.encryptPart("pdpp.c~.s", clear);
    expect(stream[0]).toBe(0x56);
    expect(hex(await keys.decrypt("pdpp.c~.s", stream))).toBe(hex(clear));
    const pgp = await keys.encrypt("pdpp.c~.s", clear);
    expect(hex(await keys.decrypt("pdpp.c~.s", pgp))).toBe(hex(clear));
    await expect(keys.decrypt("pdpp.c~.other", stream)).rejects.toThrow();
  });

  it("leaves the legacy master key on the raw signature bytes", () => {
    // Legacy keys are out of scope for normalization: encodings still differ.
    expect(hex(deriveMasterKey(HIGH_S))).not.toBe(
      hex(deriveMasterKey(SIGNATURE)),
    );
  });

  it("refuses a legacy-v1 root without the capsule signature", () => {
    const drkOnly = createKeyring({ drk: DRK, streamRoot: "legacy-v1" });
    const error = thrown(() => createStreamSyncKeyPorts(drkOnly));
    expect(error).toBeInstanceOf(StreamSyncKeyConfigError);
    expect(error).toMatchObject({ code: "STREAM_SYNC_KEY_CONFIG" });
  });

  it("roots K_ns in the DRK for a drk root", async () => {
    const keys = createStreamSyncKeyPorts(
      createKeyring({
        drk: DRK,
        legacyMasterSig: SIGNATURE,
        streamRoot: "drk",
      }),
    );
    const kNs = hkdfSync(
      "sha256",
      DRK,
      "vana",
      "scope:pdpp-stream-sync/namespace/v1",
      32,
    );
    const expected = createHmac("sha256", Buffer.from(kNs))
      .update(message)
      .digest("hex");
    expect(hex(await keys.namespaceHmac(message))).toBe(expected);
    const signatureRooted = await createStreamSyncKeyPorts(
      legacy(SIGNATURE),
    ).namespaceHmac(message);
    expect(hex(signatureRooted)).not.toBe(expected);
  });

  it("refuses a drk root without the DRK", () => {
    const error = thrown(() =>
      createStreamSyncKeyPorts(
        createKeyring({ legacyMasterSig: SIGNATURE, streamRoot: "drk" }),
      ),
    );
    expect(error).toBeInstanceOf(StreamSyncKeyConfigError);
  });

  it("frames a head written under a drk root and opens it", async () => {
    const keys = createStreamSyncKeyPorts(drkRooted);
    const clear = new TextEncoder().encode('{"head":1}');
    const cipher = await keys.encrypt("pdpp.c~.s", clear);
    expect(parseObject(cipher)).toMatchObject({
      kind: "framed",
      payloadKind: "openpgp",
      drkId: drkId(DRK),
    });
    expect(hex(await keys.decrypt("pdpp.c~.s", cipher))).toBe(hex(clear));
  });

  it("frames a part written under a drk root and opens it", async () => {
    const keys = createStreamSyncKeyPorts(drkRooted);
    const clear = new Uint8Array(70_000).map((_, i) => i % 251);
    const cipher = await keys.encryptPart("pdpp.c~.s", clear);
    expect(parseObject(cipher)).toMatchObject({
      kind: "framed",
      payloadKind: "stream",
      drkId: drkId(DRK),
    });
    expect(hex(await keys.decrypt("pdpp.c~.s", cipher))).toBe(hex(clear));
  });

  it("refuses a framed object of a DRK it does not hold, retryably", async () => {
    const clear = new TextEncoder().encode("x");
    const head = await createStreamSyncKeyPorts(drkRooted).encrypt("s", clear);
    const part = await createStreamSyncKeyPorts(drkRooted).encryptPart(
      "s",
      clear,
    );
    const otherDrk = createStreamSyncKeyPorts(
      createKeyring({ drk: DRK.map((b) => b ^ 0xff), streamRoot: "drk" }),
    );
    const signatureOnly = createStreamSyncKeyPorts(legacy(SIGNATURE));
    for (const keys of [otherDrk, signatureOnly]) {
      for (const cipher of [head, part]) {
        const error = await keys.decrypt("s", cipher).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(KeyUnavailableError);
        expect(error).toMatchObject({ retryable: true, drkId: drkId(DRK) });
      }
    }
  });

  it("refuses an unframed object without the signature, retryably", async () => {
    const legacyKeys = createStreamSyncKeyPorts(legacy(SIGNATURE));
    const clear = new TextEncoder().encode("x");
    const head = await legacyKeys.encrypt("s", clear);
    const part = await legacyKeys.encryptPart("s", clear);
    for (const cipher of [head, part]) {
      const error = await createStreamSyncKeyPorts(drkRooted)
        .decrypt("s", cipher)
        .catch((e: unknown) => e);
      expect(error).toBeInstanceOf(LegacyKeyUnavailableError);
      expect(error).toMatchObject({ retryable: true });
    }
  });

  it("opens unframed objects with the normalized signature under a drk root", async () => {
    const clear = new TextEncoder().encode("legacy bytes");
    const highS = createStreamSyncKeyPorts(legacy(HIGH_S));
    const head = await highS.encrypt("s", clear);
    const part = await highS.encryptPart("s", clear);
    const migrated = createStreamSyncKeyPorts(
      createKeyring({ drk: DRK, legacyMasterSig: V01, streamRoot: "drk" }),
    );
    expect(hex(await migrated.decrypt("s", head))).toBe(hex(clear));
    expect(hex(await migrated.decrypt("s", part))).toBe(hex(clear));
  });

  it("writes unframed under a legacy-v1 root that also holds the DRK", async () => {
    const both = createStreamSyncKeyPorts(
      createKeyring({
        drk: DRK,
        legacyMasterSig: SIGNATURE,
        streamRoot: "legacy-v1",
      }),
    );
    const clear = new TextEncoder().encode("x");
    const head = await both.encrypt("s", clear);
    const part = await both.encryptPart("s", clear);
    expect(parseObject(head).kind).toBe("legacy-openpgp");
    expect(parseObject(part).kind).toBe("legacy-stream");
    const signatureOnly = createStreamSyncKeyPorts(legacy(SIGNATURE));
    expect(hex(await signatureOnly.decrypt("s", head))).toBe(hex(clear));
    expect(hex(await signatureOnly.decrypt("s", part))).toBe(hex(clear));
    expect(hex(await both.namespaceHmac(message))).toBe(
      hex(await signatureOnly.namespaceHmac(message)),
    );
  });
});

describe("createStreamSyncKeyPorts against vectors/v3.json (DRK root)", () => {
  const json = (url: URL) => JSON.parse(readFileSync(url, "utf8"));
  const sdk = json(new URL("./__fixtures__/drk-v1.core.json", import.meta.url));
  const v3 = json(
    new URL("../../../stream-sync/vectors/v3.json", import.meta.url),
  );
  const root = v3.drkRoot;
  const bytes = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
  const keys = createStreamSyncKeyPorts(
    createKeyring({ drk: bytes(root.drkHex), streamRoot: "drk" }),
  );

  it("uses the SDK fixture DRK", () => {
    expect(sdk.version).toBe(2);
    expect(root.drkHex).toBe(sdk.inputs.drk);
    expect(root.drkId).toBe(sdk.drkId.value);
    expect(root.frames).toEqual({
      openpgp: sdk.frames.openpgp.bytes,
      stream: sdk.frames.stream.bytes,
    });
  });

  it("gives the vector keyCheck and ns", async () => {
    const hmac = (m: Uint8Array) => keys.namespaceHmac(m);
    expect(await deriveKeyCheck(hmac)).toBe(root.keyCheck);
    expect(await deriveNs(hmac, root.ns.connector, root.ns.accountId)).toBe(
      root.ns.ns,
    );
  });

  it("opens the framed head and the framed part", async () => {
    const clear = (text: string) => hex(new TextEncoder().encode(text));
    const head = await keys.decrypt(root.head.scope, bytes(root.head.bytesHex));
    expect(hex(head)).toBe(clear(root.head.clearText));
    const part = await keys.decrypt(root.part.scope, bytes(root.part.bytesHex));
    expect(hex(part)).toBe(clear(root.part.clearText));
  });

  it("seals the framed part byte for byte with the vector nonce", async () => {
    const inner = await sealBytes(
      bytes(root.part.contentKeyHex),
      new TextEncoder().encode(root.part.clearText),
      () => bytes(root.part.nonceHex),
    );
    const framed = encodeFrame(
      { payloadKind: "stream", drkId: root.drkId },
      inner,
    );
    expect(hex(framed)).toBe(root.part.bytesHex);
  });

  it("refuses the vector objects with the signature root alone", async () => {
    const signatureOnly = createStreamSyncKeyPorts(legacy(SIGNATURE));
    for (const object of [root.head, root.part]) {
      const error = await signatureOnly
        .decrypt(object.scope, bytes(object.bytesHex))
        .catch((e: unknown) => e);
      expect(error).toBeInstanceOf(KeyUnavailableError);
    }
  });
});
