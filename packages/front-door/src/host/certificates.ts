import { spawnSync } from "node:child_process";
import { createPublicKey, randomBytes } from "node:crypto";
import { once } from "node:events";
import { open, rm } from "node:fs/promises";
import { request, type IncomingMessage } from "node:http";
import { isAbsolute, join } from "node:path";
import { Readable } from "node:stream";
import type { S3 } from "@aws-sdk/client-s3";
import type { TlsCsr } from "../contracts/index.js";
import { checkChain, MAX_CHAIN_BYTES, requestInfo } from "../front/tls.js";
import { readCsr } from "./control.js";
import { pendingChainFile, type LauncherConfig } from "./launcher.js";

type Config = Pick<LauncherConfig, "runDir" | "tlsChainFile">;

function s3Object(uri: string) {
  const match =
    /^s3:\/\/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\/([A-Za-z0-9._/-]+)$/.exec(uri);
  if (
    !match ||
    match[2].split("/").some((part) => !part || part === "." || part === "..")
  )
    throw new Error("Expected an S3 object URI");
  return { Bucket: match[1], Key: match[2] };
}

async function operator(
  { runDir }: Config,
  commit?: { csr: string; id: string },
): Promise<IncomingMessage> {
  const req = request({
    socketPath: join(runDir, "csr.sock"),
    method: commit ? "PUT" : "GET",
    path: commit ? "/v1/tls-chain" : "/v1/tls-csr",
    signal: AbortSignal.timeout(5000),
    agent: false,
  });
  const response = once(req, "response");
  req.end(commit && JSON.stringify(commit));
  const [res] = (await response) as [IncomingMessage];
  return res;
}

async function current(config: Config): Promise<TlsCsr> {
  const res = await operator(config);
  if (res.statusCode !== 200) {
    res.destroy();
    throw new Error("CSR unavailable");
  }
  return readCsr(res);
}

export async function publishRequest(
  config: Config,
  uri: string,
  s3: Pick<S3, "putObject">,
): Promise<void> {
  const target = s3Object(uri);
  const bundle = await current(config);
  requestKey(bundle.csr);
  await s3.putObject({
    ...target,
    ContentType: "application/json",
    Body: JSON.stringify(bundle),
  });
}

// Some OpenSSL versions exit zero on a bad signature. Require the success message too.
function requestKey(csr: string, hostname?: string) {
  const result = spawnSync(
    "openssl",
    ["req", "-verify", "-noout", "-pubkey", "-text"],
    {
      input: csr,
      encoding: "utf8",
      timeout: 5000,
    },
  );
  if (
    result.status !== 0 ||
    !/\bverify OK$/m.test(result.stderr + "\n" + result.stdout)
  )
    throw new Error("Invalid CSR");
  const key = createPublicKey(result.stdout);
  const name = /X509v3 Subject Alternative Name:\s+DNS:([a-zA-Z0-9.-]+)$/m.exec(
    result.stdout,
  )?.[1];
  if (!name || (hostname !== undefined && name !== hostname))
    throw new Error("Unexpected CSR name");

  // Check the signed CertificationRequestInfo byte for byte against the guest
  // encoder. This also rejects duplicate extensions or extra, wrapped SANs.
  const bytes = Buffer.from(csr.split("\n").slice(1, -2).join(""), "base64");
  const start = bytes[1] === 0x81 ? 3 : bytes[1] === 0x82 ? 4 : 2;
  const info = requestInfo(key, name);
  if (!bytes.subarray(start, start + info.length).equals(info))
    throw new Error("Unexpected CSR fields");
  return key;
}

export async function installChain(
  config: Config,
  uri: string,
  hostname: string,
  s3: Pick<S3, "getObject">,
  roots?: readonly string[],
): Promise<void> {
  const file = config.tlsChainFile;
  if (!file || !isAbsolute(file))
    throw new Error("Missing absolute chain path");
  const { Body, ContentLength } = await s3.getObject(s3Object(uri));
  if (!(Body instanceof Readable)) throw new Error("Missing chain");
  let pem = "";
  for await (const chunk of Body) {
    if (!Buffer.isBuffer(chunk) || pem.length + chunk.length > MAX_CHAIN_BYTES)
      throw new Error("Invalid chain");
    pem += chunk.toString("latin1");
  }
  if (pem.length !== ContentLength) throw new Error("Incomplete chain");

  // Read after the download so a restart during S3 I/O cannot leave us with an old CSR.
  const { csr } = await current(config);
  const cert = checkChain({
    pem,
    key: requestKey(csr, hostname),
    singleName: true,
    hostname,
    roots,
    now: new Date(),
  });
  if (cert.trim() !== pem.replaceAll("\r\n", "\n").trim())
    throw new Error("Unexpected chain content");
  const id = randomBytes(16).toString("hex");
  const temp = pendingChainFile(file, id);
  const staged = await open(temp, "wx", 0o600);
  try {
    try {
      await staged.writeFile(cert);
    } finally {
      await staged.close();
    }
    const res = await operator(config, { csr, id });
    res.resume();
    if (res.statusCode === 409) throw new Error("CSR changed");
    if (res.statusCode !== 204) throw new Error("Chain commit failed");
  } finally {
    await rm(temp, { force: true });
  }
}
