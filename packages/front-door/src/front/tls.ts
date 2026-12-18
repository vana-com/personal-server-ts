/**
 * The front door's own certificate. The key comes from the keeper and never
 * leaves this process. The host only carries the public chain, so a chain is
 * served only if it belongs to this key and name and leads to a known root.
 */

import {
  createPrivateKey,
  createPublicKey,
  sign,
  X509Certificate,
  type KeyObject,
} from "node:crypto";
import { rootCertificates } from "node:tls";
import { p256 } from "@noble/curves/p256";
import type { FrontKeeper, HostControl } from "../contracts/index.js";
import { HostError } from "../host/errors.js";
import { bounded, type Clock } from "./clock.js";
import type { EventName, Report } from "./report.js";

export const MAX_CHAIN_BYTES = 64 * 1024;
const MAX_CHAIN_LENGTH = 6;
const FIRST_LOAD_RETRY_MS = 30_000;
const RELOAD_MS = 3_600_000;
const SERVER_AUTH = "1.3.6.1.5.5.7.3.1";
const PEM_BLOCK =
  /-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----/g;

export type ChainFault = Extract<EventName, `chain-${string}`>;

export class ChainRefused extends Error {
  override readonly name = "ChainRefused";
  constructor(readonly fault: ChainFault) {
    super(fault);
  }
}

export interface Certificate {
  key: string;
  cert: string;
}

/** The key for one public name: the same one after every restart. */
export async function openTlsKey(
  keeper: Pick<FrontKeeper, "deriveKey">,
  hostname: string,
): Promise<KeyObject> {
  const { key } = await keeper.deriveKey(`front/tls/${hostname}/v1`);
  try {
    const point = p256.getPublicKey(key, false);
    const text = (bytes: Uint8Array) =>
      Buffer.from(bytes).toString("base64url");
    return createPrivateKey({
      format: "jwk",
      key: {
        kty: "EC",
        crv: "P-256",
        d: text(key),
        x: text(point.subarray(1, 33)),
        y: text(point.subarray(33)),
      },
    });
  } finally {
    key.fill(0);
  }
}

/** The exact signed fields, including one DNS SAN and no subject. */
export function requestInfo(publicKey: KeyObject, hostname: string): Buffer {
  const alternativeName = der(0x30, der(0x82, Buffer.from(hostname, "ascii")));
  const extensions = der(
    0x30,
    der(0x30, OID.subjectAltName, der(0x04, alternativeName)),
  );
  return der(
    0x30,
    der(0x02, Buffer.of(0)),
    // No subject: the name is in the extension, where it is looked for.
    der(0x30),
    publicKey.export({ type: "spki", format: "der" }),
    der(0xa0, der(0x30, OID.extensionRequest, der(0x31, extensions))),
  );
}

/** PKCS#10, PEM. Public: it proves who holds the key and asks for one name. */
export function signingRequest(key: KeyObject, hostname: string): string {
  const info = requestInfo(createPublicKey(key), hostname);
  const request = der(
    0x30,
    info,
    der(0x30, OID.ecdsaWithSha256),
    der(0x03, Buffer.of(0), sign("sha256", info, key)),
  );
  const lines = request.toString("base64").match(/.{1,64}/g)!;
  return [
    "-----BEGIN CERTIFICATE REQUEST-----",
    ...lines,
    "-----END CERTIFICATE REQUEST-----",
    "",
  ].join("\n");
}

const OID = {
  subjectAltName: Buffer.from("0603551d11", "hex"),
  extensionRequest: Buffer.from("06092a864886f70d01090e", "hex"),
  ecdsaWithSha256: Buffer.from("06082a8648ce3d040302", "hex"),
};

function der(tag: number, ...parts: Uint8Array[]): Buffer {
  const body = Buffer.concat(parts);
  if (body.length < 0x80)
    return Buffer.concat([Buffer.of(tag, body.length), body]);
  const size = body.length > 0xff ? [body.length >> 8] : [];
  return Buffer.concat([
    Buffer.of(tag, 0x81 + size.length, ...size, body.length & 0xff),
    body,
  ]);
}

/**
 * The certificates to serve, our own first, or `ChainRefused`. Attack row 17: a
 * host that swaps the chain gets no further than this.
 */
export function checkChain(options: {
  pem: string;
  key: KeyObject;
  hostname: string;
  now: Date;
  /** The installer requires the exact, sole DNS SAN from the CSR. */
  singleName?: boolean;
  /** PEM. Default: the public roots that Node knows. */
  roots?: readonly string[];
}): string {
  const { pem, key, hostname, now, roots = rootCertificates } = options;
  if (pem.trim() === "") throw new ChainRefused("chain-missing");
  const given = readCertificates(pem);
  const own = given[0]!;
  const matches =
    key.type === "public"
      ? own.publicKey.equals(key)
      : own.checkPrivateKey(key);
  if (!matches) throw new ChainRefused("chain-wrong-key");
  // A list of purposes that leaves out this one, or a name of somebody else.
  const purposes = own.keyUsage as string[] | undefined;
  if (
    (options.singleName && own.subjectAltName !== `DNS:${hostname}`) ||
    !own.checkHost(hostname, { subject: "never" }) ||
    (purposes && !purposes.includes(SERVER_AUTH))
  )
    throw new ChainRefused("chain-wrong-name");

  const trusted = roots.map((root) => new X509Certificate(root));
  const path = [own];
  for (;;) {
    const last = path.at(-1)!;
    if (!isCurrent(last, now)) throw new ChainRefused("chain-wrong-dates");
    const issued = (by: X509Certificate) =>
      by.ca && last.checkIssued(by) && last.verify(by.publicKey);
    if (trusted.some((root) => issued(root) && isCurrent(root, now)))
      return path.map((certificate) => certificate.toString()).join("");
    const next = given.find((other) => !path.includes(other) && issued(other));
    if (!next) throw new ChainRefused("chain-not-trusted");
    path.push(next);
  }
}

function readCertificates(pem: string): X509Certificate[] {
  const blocks = pem.length <= MAX_CHAIN_BYTES ? pem.match(PEM_BLOCK) : null;
  if (!blocks || blocks.length > MAX_CHAIN_LENGTH)
    throw new ChainRefused("chain-not-readable");
  try {
    return blocks.map((block) => new X509Certificate(block));
  } catch {
    throw new ChainRefused("chain-not-readable");
  }
}

function isCurrent({ validFrom, validTo }: X509Certificate, now: Date) {
  const at = now.getTime();
  return Date.parse(validFrom) <= at && at < Date.parse(validTo);
}

/**
 * Fetches the chain until there is a good one, then again every hour for the
 * renewed one. A chain that does not pass never replaces the one in use.
 */
export function followChain(options: {
  host: Pick<HostControl, "tlsChain">;
  key: KeyObject;
  hostname: string;
  roots?: readonly string[];
  clock: Clock;
  report: Report;
  date?: () => Date;
  /** Called with the first good chain, and with each one that differs. */
  use(certificate: Certificate): void;
}): () => void {
  const { host, key, hostname, roots, clock, report } = options;
  const date = options.date ?? (() => new Date());
  const keyPem = key.export({ type: "pkcs8", format: "pem" }) as string;
  let inUse = "";
  const controller = new AbortController();
  let stopped = false;
  let cancel: () => void = () => undefined;
  let said: EventName | undefined;

  const load = async () => {
    let outcome: EventName;
    try {
      const pem = await bounded(clock, host.tlsChain(), {
        signal: controller.signal,
      });
      const cert = checkChain({ pem, key, hostname, roots, now: date() });
      if (stopped) return;
      outcome = "chain-loaded";
      if (cert !== inUse) {
        options.use({ key: keyPem, cert });
        inUse = cert;
        said = undefined;
      }
    } catch (error) {
      if (error instanceof ChainRefused) outcome = error.fault;
      else if (error instanceof HostError && error.code === "not-configured")
        outcome = "chain-missing";
      else outcome = "host-unreachable";
    }
    if (stopped) return;
    if (outcome !== said) report(outcome);
    said = outcome;
    cancel = clock.after(
      inUse ? RELOAD_MS : FIRST_LOAD_RETRY_MS,
      () => void load(),
    );
  };
  void load();
  return () => {
    stopped = true;
    controller.abort();
    cancel();
  };
}
