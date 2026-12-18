import { execFileSync } from "node:child_process";
import { Readable } from "node:stream";
import { generateKeyPairSync, X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeEach, expect, it, vi } from "vitest";
import { createTestAuthority } from "../front/certificates.test-utils.js";
import { signingRequest } from "../front/tls.js";
import { createControlServer } from "./control.js";
import { pendingChainFile } from "./launcher.js";
import { createTestHost, type TestHost } from "./launcher.test-utils.js";
import { installChain, publishRequest } from "./certificates.js";

const hostname = "mcp.example.org";
const request = () =>
  signingRequest(
    generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey,
    hostname,
  );
const bundle = { csr: request(), attestationDocument: "ab12" };
const uri = "s3://example-bucket/dev/request.json";
const authority = createTestAuthority();
let host: TestHost;
let control: ReturnType<typeof createControlServer>;
let dir: string;
let config: { runDir: string; tlsChainFile: string };

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "exchange-"));
  const tlsChainFile = join(dir, "chain.pem");
  host = await createTestHost({ tlsChainFile });
  config = { runDir: host.runDir, tlsChainFile };
  control = createControlServer(host.launcher, () => {});
  await host.launcher.open(async () => {
    await control.listen(0, "127.0.0.1", join(host.runDir, "csr.sock"));
  });
});
afterAll(() => authority.close());
afterEach(async () => {
  await control.close();
  await host.cleanup();
  await rm(dir, { recursive: true, force: true });
});

it("publishes only the launcher's current request and proof", async () => {
  const putObject = vi.fn().mockResolvedValue({});
  await expect(publishRequest(config, uri, { putObject })).rejects.toThrow();
  expect(putObject).not.toHaveBeenCalled();
  await host.launcher.publishCsr(bundle);
  await publishRequest(config, uri, { putObject });
  expect(putObject).toHaveBeenCalledExactlyOnceWith({
    Bucket: "example-bucket",
    Key: "dev/request.json",
    ContentType: "application/json",
    Body: JSON.stringify(bundle),
  });
});

const chainUri = "s3://example-bucket/dev/chain.pem";
const chain = (csr: string) =>
  authority.issue(csr, [hostname]) + authority.intermediate;
const download = (pem: string) => ({
  getObject: vi.fn().mockResolvedValue({
    Body: Readable.from([Buffer.from(pem)]),
    ContentLength: Buffer.byteLength(pem),
  }),
});

it("installs a trusted matching chain through the live launcher", async () => {
  await host.launcher.publishCsr(bundle);
  const pem = chain(bundle.csr);
  const s3 = download(pem);
  await installChain(config, chainUri, hostname, s3, [authority.root]);
  expect(s3.getObject).toHaveBeenCalledExactlyOnceWith({
    Bucket: "example-bucket",
    Key: "dev/chain.pem",
  });
  expect(await host.launcher.tlsChain()).toBe(pem);
});

it("keeps the installed file when a new front publishes during download", async () => {
  await host.launcher.publishCsr(bundle);
  const previous = chain(bundle.csr);
  await writeFile(config.tlsChainFile, previous);
  const s3 = {
    getObject: vi.fn(async () => {
      await host.launcher.publishCsr({ ...bundle, csr: request() });
      return download(previous).getObject();
    }),
  };
  await expect(
    installChain(config, chainUri, hostname, s3, [authority.root]),
  ).rejects.toThrow("chain-wrong-key");
  expect(await readdir(dir)).toEqual(["chain.pem"]);
  expect(await host.launcher.tlsChain()).toBe(previous);
});

it("preserves the last chain on S3, content and trust failures", async () => {
  await host.launcher.publishCsr(bundle);
  const previous = chain(bundle.csr);
  await writeFile(config.tlsChainFile, previous);
  for (const s3 of [
    { getObject: vi.fn().mockRejectedValue(new Error("S3 unavailable")) },
    { getObject: vi.fn().mockResolvedValue({}) },
    download("x".repeat(65537)),
    download(previous + "garbage"),
    download(chain(request())),
    download(
      authority.issue(bundle.csr, ["another.example.org"]) +
        authority.intermediate,
    ),
  ]) {
    await expect(
      installChain(config, chainUri, hostname, s3, [authority.root]),
    ).rejects.toThrow();
    expect(await host.launcher.tlsChain()).toBe(previous);
  }
  await expect(
    installChain(config, chainUri, hostname, download(previous)),
  ).rejects.toThrow("chain-not-trusted");
});

it("refuses ambiguous destinations before calling S3", async () => {
  const putObject = vi.fn();
  await host.launcher.publishCsr(bundle);
  for (const bad of [
    "https://example.org/csr",
    "s3://example-bucket/",
    "s3://example-bucket/dev/../csr",
    uri + "?versionId=1",
  ])
    await expect(publishRequest(config, bad, { putObject })).rejects.toThrow(
      "S3 object URI",
    );
  expect(putObject).not.toHaveBeenCalled();
});

it("does not upload a malformed request", async () => {
  const putObject = vi.fn();
  await host.launcher.publishCsr({
    ...bundle,
    csr: "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n",
  });
  await expect(publishRequest(config, uri, { putObject })).rejects.toThrow(
    "Invalid CSR",
  );
  expect(putObject).not.toHaveBeenCalled();
});

it("refuses a same-key certificate when the CLI name differs from the CSR", async () => {
  const key = generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  }).privateKey;
  const csr = signingRequest(key, "one.example.org");
  const other = "two.example.org";
  const pem = authority.issue(csr, [other]) + authority.intermediate;
  await host.launcher.publishCsr({ ...bundle, csr });
  await expect(
    installChain(config, chainUri, other, download(pem), [authority.root]),
  ).rejects.toThrow("CSR");
  expect(await readdir(dir)).toEqual([]);
});

it.each([[hostname, "extra.example.org"], ["*.example.org"]])(
  "refuses extra or wildcard leaf SANs starting with %s",
  async (...names) => {
    await host.launcher.publishCsr(bundle);
    const pem = authority.issue(bundle.csr, names) + authority.intermediate;
    await expect(
      installChain(config, chainUri, hostname, download(pem), [authority.root]),
    ).rejects.toThrow("chain-wrong-name");
    expect(await readdir(dir)).toEqual([]);
  },
);

it.each(["expired", "not yet valid"])(
  "rejects a leaf that is %s",
  async (state) => {
    await host.launcher.publishCsr(bundle);
    const pem = chain(bundle.csr);
    const leaf = new X509Certificate(pem);
    const when =
      state === "expired"
        ? Date.parse(leaf.validTo)
        : Date.parse(leaf.validFrom) - 1;
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      vi.setSystemTime(when);
      await expect(
        installChain(config, chainUri, hostname, download(pem), [
          authority.root,
        ]),
      ).rejects.toThrow("chain-wrong-dates");
    } finally {
      vi.useRealTimers();
    }
    expect(await readdir(dir)).toEqual([]);
  },
);

it.each(["interrupted", "partial"])(
  "preserves the previous chain when the download is %s",
  async (failure) => {
    await host.launcher.publishCsr(bundle);
    const previous = chain(bundle.csr);
    await writeFile(config.tlsChainFile, previous);
    // Even the bytes before the interruption form a valid chain.
    const pem = Buffer.from(chain(bundle.csr));
    async function* chunks() {
      yield pem;
      if (failure === "interrupted") throw new Error("Download interrupted");
    }
    const s3 = {
      getObject: vi.fn().mockResolvedValue({
        Body: Readable.from(chunks()),
        ContentLength: pem.length + 10,
      }),
    };
    await expect(
      installChain(config, chainUri, hostname, s3, [authority.root]),
    ).rejects.toThrow(
      failure === "interrupted" ? "Download interrupted" : "Incomplete chain",
    );
    expect(await host.launcher.tlsChain()).toBe(previous);
    expect(await readdir(dir)).toEqual(["chain.pem"]);
  },
);

it("refuses a replacement CSR immediately before the launcher commits", async () => {
  await host.launcher.publishCsr(bundle);
  const previous = chain(bundle.csr);
  await writeFile(config.tlsChainFile, previous);
  const commit = host.launcher.commitTlsChain;
  const replacement = { ...bundle, csr: request() };
  const attempt = vi
    .spyOn(host.launcher, "commitTlsChain")
    .mockImplementationOnce((...args) => {
      void host.launcher.publishCsr(replacement);
      return commit(...args);
    });
  await expect(
    installChain(config, chainUri, hostname, download(chain(bundle.csr)), [
      authority.root,
    ]),
  ).rejects.toThrow("CSR changed");
  expect(attempt).toHaveBeenCalledOnce();
  expect(host.launcher.tlsCsr()).toEqual(replacement);
  expect(await host.launcher.tlsChain()).toBe(previous);
  expect(await readdir(dir)).toEqual(["chain.pem"]);
});

it("commits the chain before a queued CSR replacement can run", async () => {
  await host.launcher.publishCsr(bundle);
  const replacement = { ...bundle, csr: request() };
  const id = "a".repeat(32);
  const file = config.tlsChainFile;
  await writeFile(file, "previous");
  await writeFile(pendingChainFile(file, id), "renewed");

  // Queue the next publisher before entering the commit. Even a single
  // await between the CSR check and rename would let it see the old file.
  const atReplacement = Promise.resolve().then(async () => {
    const visible = readFileSync(file, "utf8");
    await host.launcher.publishCsr(replacement);
    return visible;
  });
  host.launcher.commitTlsChain(bundle.csr, id);
  expect(await atReplacement).toBe("renewed");
  expect(host.launcher.tlsCsr()).toEqual(replacement);
});

it("restricts the commit to a staged sibling of the configured chain", async () => {
  await host.launcher.publishCsr(bundle);
  for (const id of ["", "../chain.pem", "/tmp/other", "f".repeat(33)]) {
    expect(() => host.launcher.commitTlsChain(bundle.csr, id)).toThrow(
      "bad-request",
    );
  }
});

it("refuses a multi-name request even when the leaf has the expected name alone", async () => {
  const conf = join(dir, "req.cnf");
  await writeFile(
    conf,
    [
      "[req]",
      "distinguished_name=dn",
      "req_extensions=san",
      "[dn]",
      "[san]",
      `subjectAltName=DNS:${hostname},DNS:extra.example.org`,
    ].join("\n"),
  );
  const key = generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  }).privateKey;
  const keyFile = join(dir, "test.key");
  await writeFile(keyFile, key.export({ format: "pem", type: "pkcs8" }));
  const csr = execFileSync(
    "openssl",
    ["req", "-new", "-config", conf, "-key", keyFile, "-subj", "/"],
    { encoding: "utf8" },
  );
  await host.launcher.publishCsr({ ...bundle, csr });
  await expect(
    installChain(config, chainUri, hostname, download(chain(csr)), [
      authority.root,
    ]),
  ).rejects.toThrow("CSR");
  await expect(host.launcher.tlsChain()).rejects.toThrow("not-configured");
});
