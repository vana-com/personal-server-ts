import { randomUUID } from "node:crypto";
import { buildWeb3SignedHeader } from "@opendatalabs/vana-sdk/node";
import { isAddress } from "viem";
import type { AgentServerOptions } from "./http.js";
import { userPsId } from "../identity/paths.js";
import { deriveEnclaveAccount } from "../identity/wallet.js";

export class StorageReadRefused extends Error {}

const BODY_KEYS = new Set(["owner", "chainId", "method", "uri"]);
const READ_METHODS = new Set(["GET", "HEAD"]);
/** A signed read replays until it expires, so it lives one minute. */
const READ_CLAIM_TTL_SECONDS = 60;
const MAX_URI_LENGTH = 2048;
/** Storage serves owner + scope (one or more segments) + version. */
const MAX_KEY_SEGMENTS = 16;

/**
 * One blob of `owner` on `chainId`: a key of two or more segments, as storage
 * serves them (the middle segments joined are the scope), written as the
 * storage adapter writes it: each segment exactly `encodeURIComponent` of its
 * value, so no encoded separator, dot segment or alternative spelling of a
 * path gets a signature.
 */
function isOwnedBlobPath(uri: string, chainId: number, owner: string) {
  const prefix = `/v1/chains/${chainId}/blobs/${owner.toLowerCase()}/`;
  if (uri.length > MAX_URI_LENGTH || !uri.startsWith(prefix)) return false;
  const segments = uri.slice(prefix.length).split("/");
  return (
    segments.length >= 2 &&
    segments.length <= MAX_KEY_SEGMENTS &&
    segments.every((segment) => {
      let value: string;
      try {
        value = decodeURIComponent(segment);
      } catch {
        return false;
      }
      return (
        value.length > 0 &&
        value !== "." &&
        value !== ".." &&
        !/[\\/]/.test(value) &&
        encodeURIComponent(value) === segment
      );
    })
  );
}

/**
 * The audience job-result signing uses (the configured storage URL's origin),
 * restricted to https, or http on loopback.
 */
function storageOrigin(value: string): string {
  const url = new URL(value);
  if (
    (url.protocol !== "https:" &&
      !(
        url.protocol === "http:" &&
        ["127.0.0.1", "localhost"].includes(url.hostname)
      )) ||
    url.username ||
    url.password
  )
    throw new StorageReadRefused("Invalid configured origin");
  return url.origin;
}

/**
 * Signs one blob GET or HEAD for the sandbox holding `token`, with the key of
 * the identity it was placed for. A closed vocabulary: the caller names only
 * the method and the path; the audience is the node's configured storage
 * origin, and the path must lie inside the bound owner's blob namespace on the
 * node's chain. Storage itself checks that the key is a server the owner
 * registered, so this adds no gateway round trip per read.
 */
export async function signStorageRead(
  options: AgentServerOptions,
  token: string,
  value: unknown,
): Promise<{ authorization: string }> {
  const jobs = options.jobs;
  if (
    !jobs ||
    typeof value !== "object" ||
    value === null ||
    Array.isArray(value)
  )
    throw new StorageReadRefused("Storage reads unavailable");
  const body = value as Record<string, unknown>;
  // An unknown or rotated token is refused (403) like additions signing,
  // not answered 401 as job-result signing does.
  const lookup = jobs.lookupSandbox(token);
  if (
    lookup.kind !== "active" ||
    Object.keys(body).some((key) => !BODY_KEYS.has(key)) ||
    typeof body.owner !== "string" ||
    !isAddress(body.owner) ||
    body.chainId !== jobs.chainId ||
    userPsId(jobs.chainId, body.owner) !== lookup.identity.userPsId ||
    typeof body.method !== "string" ||
    !READ_METHODS.has(body.method) ||
    typeof body.uri !== "string" ||
    !isOwnedBlobPath(body.uri, jobs.chainId, body.owner)
  )
    throw new StorageReadRefused("Read refused");
  let aud: string;
  try {
    aud = storageOrigin(jobs.storageApiUrl);
  } catch {
    throw new StorageReadRefused("Invalid configured origin");
  }
  const account = await deriveEnclaveAccount(
    options.client,
    lookup.identity.userPsId,
    lookup.identity.epoch,
  );
  const iat = Math.floor(Date.now() / 1000);
  const authorization = await buildWeb3SignedHeader({
    signMessage: account.signMessage,
    aud,
    method: body.method,
    uri: body.uri,
    iat,
    exp: iat + READ_CLAIM_TTL_SECONDS,
    nonce: randomUUID(),
  });
  // Derivation and signing are asynchronous: never release a claim for a
  // placement that changed meanwhile.
  const fresh = jobs.lookupSandbox(token);
  if (
    fresh.kind !== "active" ||
    fresh.key !== lookup.key ||
    fresh.generation !== lookup.generation ||
    fresh.identity.userPsId !== lookup.identity.userPsId ||
    fresh.identity.epoch !== lookup.identity.epoch
  )
    throw new StorageReadRefused("Placement changed");
  return { authorization };
}
