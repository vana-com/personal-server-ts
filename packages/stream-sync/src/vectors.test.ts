import { createHash, createHmac } from "node:crypto";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { keccak_256 } from "@noble/hashes/sha3";
import { describe, expect, it } from "vitest";
import { runVectors } from "./vectors.js";
import { controlHashes, deriveKeyCheck, deriveNs } from "./namespace.js";
import { nodePorts } from "./test-support/ports.js";

const vectors = JSON.parse(
  readFileSync(new URL("../vectors/v2.json", import.meta.url), "utf8"),
);

// v1.json records the v1 truth (head format 4 is unsupported) for
// implementations still on v1. It stays byte-for-byte frozen.
const V1_SHA256 =
  "a6423885d8d98c6e20ced252a2a2d44f2de7478ea06060758649dec543c78d1b";

describe("vectors/v1.json", () => {
  it("is frozen", () => {
    const bytes = readFileSync(new URL("../vectors/v1.json", import.meta.url));
    expect(createHash("sha256").update(bytes).digest("hex")).toBe(V1_SHA256);
  });
});

describe("vectors/v2.json", () => {
  it("passes every check with node:crypto and @noble/hashes ports", async () => {
    const report = await runVectors(vectors, nodePorts);
    expect(report.failures).toEqual([]);
    expect(report.checks).toBeGreaterThan(250);
  });

  it("matches its generator", () => {
    const script = new URL("../scripts/generate-vectors.mjs", import.meta.url);
    expect(() =>
      execFileSync(process.execPath, [script.pathname, "--check"], {
        stdio: "pipe",
      }),
    ).not.toThrow();
  });

  it("covers every decide table row and the named traces", () => {
    const rows = new Set(vectors.decide.map((c: { row: string }) => c.row));
    expect(rows.size).toBeGreaterThanOrEqual(20);
    const traces = vectors.traces.map((t: { name: string }) => t.name);
    expect(traces).toEqual(
      expect.arrayContaining([
        "replay after delete (trace A)",
        "split run",
        "stale userConnect entry (trace B)",
        "no-op onto a complete:false base (ruling Q9)",
      ]),
    );
  });

  it("fails loudly when a port disagrees", async () => {
    const report = await runVectors(vectors, {
      ...nodePorts,
      sha256: async (data) =>
        new Uint8Array(createHash("sha256").update(data).update("x").digest()),
    });
    expect(report.failures.length).toBeGreaterThan(10);
  });

  it("uses a Keccak-256 that is not SHA3-256", () => {
    // Guard against a host wiring SHA3 in place of Keccak.
    const sha3 = createHash("sha3-256").update("").digest("hex");
    const keccak = Buffer.from(keccak_256(new Uint8Array())).toString("hex");
    expect(sha3).not.toBe(keccak);
    expect(
      createHmac("sha256", Buffer.alloc(32)).update("").digest().length,
    ).toBe(32);
  });
});

describe("vectors/v3.json (DRK root, spec 7.1)", () => {
  const v3 = JSON.parse(
    readFileSync(new URL("../vectors/v3.json", import.meta.url), "utf8"),
  );
  const root = v3.drkRoot;
  const drk = Buffer.from(root.drkHex, "hex");

  it("matches its generator and leaves v2 as it was", () => {
    expect(v3.version).toBe(3);
    // The generator check (above) covers v1, v2 and v3 in one run.
    expect(vectors.version).toBe(2);
  });

  it("names the SDK fixture DRK", () => {
    expect(root.drkHex).toBe(
      "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    );
    const id = createHash("sha256")
      .update(Buffer.concat([Buffer.from("vana-drk-id/v1"), drk]))
      .digest()
      .subarray(0, 16)
      .toString("hex");
    expect(root.drkId).toBe(id);
  });

  it("derives K_ns, keyCheck, ns and control hashes from the DRK", async () => {
    const kNs = nodePorts.namespaceKey(drk);
    expect(Buffer.from(kNs).toString("hex")).toBe(root.kNsHex);
    const hmac = nodePorts.namespaceHmac(kNs);
    expect(await deriveKeyCheck(hmac)).toBe(root.keyCheck);
    expect(await deriveNs(hmac, root.ns.connector, root.ns.accountId)).toBe(
      root.ns.ns,
    );
    expect(await controlHashes(nodePorts.keccak256, root.keyCheck)).toEqual(
      root.controlHashes,
    );
    // A different root: nothing collides with the signature-rooted set.
    expect(root.kNsHex).not.toBe(vectors.streamMasterKey.kNsHex);
    expect(root.keyCheck).not.toBe(vectors.streamMasterKey.keyCheck);
    expect(root.ns.ns).not.toBe(vectors.streamMasterKey.ns.ns);
  });

  it("frames the head as OpenPGP and the part as STREAM", () => {
    const frame = (stream: boolean) =>
      "56444b01" + (stream ? "01" : "00") + root.drkId + "000000";
    expect(root.frames).toEqual({ openpgp: frame(false), stream: frame(true) });
    expect(root.head.bytesHex.startsWith(frame(false) + "c3")).toBe(true);
    expect(root.part.bytesHex).toMatch(
      new RegExp(`^${frame(true)}56534101${root.part.nonceHex}`),
    );
  });
});
