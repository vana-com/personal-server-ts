import type { KeyDeriver } from "../key-deriver.js";
import { configuredOrigin, signRead, type ReadSession } from "./session.js";

export class StorageReadRefused extends Error {}

const BODY_KEYS = new Set(["method", "uri"]);
const READ_METHODS = new Set(["GET", "HEAD"]);
const MAX_URI_LENGTH = 2048;
/** Storage serves owner + scope (one or more segments) + version. */
const MAX_KEY_SEGMENTS = 16;

/**
 * The scope of one blob of `owner` on `chainId`, or null when `uri` is anything
 * else. A key has two or more segments, as storage serves them (all but the last
 * joined are the scope), written as the storage adapter writes it: each segment
 * exactly `encodeURIComponent` of its value, so no encoded separator, dot
 * segment or alternative spelling of a path gets a signature.
 */
function ownedBlobScope(
  uri: string,
  chainId: number,
  owner: string,
): string | null {
  const prefix = `/v1/chains/${chainId}/blobs/${owner.toLowerCase()}/`;
  if (uri.length > MAX_URI_LENGTH || !uri.startsWith(prefix)) return null;
  const segments = uri.slice(prefix.length).split("/");
  if (segments.length < 2 || segments.length > MAX_KEY_SEGMENTS) return null;
  const values: string[] = [];
  for (const segment of segments) {
    let value: string;
    try {
      value = decodeURIComponent(segment);
    } catch {
      return null;
    }
    if (
      value.length === 0 ||
      value === "." ||
      value === ".." ||
      /[\\/]/.test(value) ||
      encodeURIComponent(value) !== segment
    )
      return null;
    values.push(value);
  }
  return values.slice(0, -1).join("/");
}

export interface StorageReadSignerOptions {
  keys: KeyDeriver;
  /** The audience is its origin: https, or http on loopback. */
  storageUrl: string;
  /**
   * Whether this session may read `scope`, decoded from the path. Asked before
   * signing and again just before the signature is returned.
   */
  allowsScope(scope: string): boolean;
}

/**
 * Signs one blob GET or HEAD with the server key of the session's owner. A
 * closed vocabulary: the caller names only the method and the path; the
 * audience is the configured storage origin, and the path must lie inside the
 * owner's blob namespace and in a scope the session may read. Storage itself
 * checks that the key is a server the owner registered, so this adds no gateway
 * round trip per read.
 */
export async function signStorageRead(
  options: StorageReadSignerOptions,
  session: ReadSession,
  value: unknown,
): Promise<{ authorization: string }> {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw new StorageReadRefused("Read refused");
  const body = value as Record<string, unknown>;
  if (
    Object.keys(body).some((key) => !BODY_KEYS.has(key)) ||
    typeof body.method !== "string" ||
    !READ_METHODS.has(body.method) ||
    typeof body.uri !== "string"
  )
    throw new StorageReadRefused("Read refused");
  const scope = ownedBlobScope(body.uri, session.chainId, session.owner);
  if (scope === null || !options.allowsScope(scope))
    throw new StorageReadRefused("Read refused");
  const aud = configuredOrigin(options.storageUrl);
  if (aud === null) throw new StorageReadRefused("Invalid configured origin");
  const authorization = await signRead(
    options.keys,
    session,
    { aud, method: body.method, uri: body.uri },
    () => options.allowsScope(scope),
  );
  if (authorization === null) throw new StorageReadRefused("Permission ended");
  return { authorization };
}
