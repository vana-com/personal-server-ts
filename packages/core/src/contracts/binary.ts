import { type DataFileEnvelope } from "@opendatalabs/vana-sdk/browser";

/**
 * Binary / unstructured data is carried inside the standard DataFileEnvelope's
 * `data` record (the envelope schema is owned by the SDK and only permits a
 * JSON object there, so the bytes are base64-encoded into a marked record).
 * This keeps the entire encrypt → upload → register → download path unchanged;
 * only ingest and read need to understand the binary shape.
 */
export const BINARY_MARKER = "$binary" as const;
export const BINARY_ENCODING = "base64" as const;

/**
 * True when a request body should be treated as a JSON object (the legacy
 * path); anything else is ingested as binary. Missing/blank Content-Type is
 * treated as JSON for backward compat. Shared by ingest and the Write API
 * attribution check so both classify a body the same way.
 */
export function isJsonContentType(request: Request): boolean {
  const ct = request.headers.get("content-type");
  if (!ct) return true;
  return ct.toLowerCase().includes("application/json");
}

/** The media type stored for a binary body: Content-Type minus parameters. */
export function normalizeBinaryMimeType(contentType: string | null): string {
  if (!contentType) return "application/octet-stream";
  // Strip any "; charset=..." / boundary parameters.
  return contentType.split(";")[0].trim() || "application/octet-stream";
}

export function binaryMimeType(request: Request): string {
  return normalizeBinaryMimeType(request.headers.get("content-type"));
}

/** Extract a filename from X-Filename or a Content-Disposition header. */
export function binaryFilename(request: Request): string | undefined {
  const explicit = request.headers.get("x-filename");
  if (explicit) return explicit;
  return filenameFromContentDisposition(
    request.headers.get("content-disposition"),
  );
}

/**
 * The filename a Content-Disposition value names. The extended `filename*`
 * wins over the plain one (RFC 6266). A quoted value keeps its spaces and its
 * backslash escapes (`\"`, `\\`) are undone; an unquoted value is trimmed.
 */
export function filenameFromContentDisposition(
  disposition: string | null | undefined,
): string | undefined {
  if (!disposition) return undefined;
  const parameters = Array.from(
    disposition.matchAll(
      /(?:^|;)\s*filename(\*)?\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^;]*))/gi,
    ),
  );
  const extended = parameters.find((match) => match[1]);
  const plain = parameters.find((match) => !match[1]);
  const selected = extended ?? plain;
  if (!selected) return undefined;
  const quoted = selected[2] !== undefined;
  const value = quoted
    ? selected[2].replace(/\\(.)/g, "$1")
    : (selected[3] ?? "").trim();
  if (!selected[1]) return value;
  const encoded = value.trim().replace(/^UTF-8''/i, "");
  try {
    const decoded = decodeURIComponent(encoded);
    if (decoded !== "") return decoded;
    if (!plain) return undefined;
    return plain[2] !== undefined
      ? plain[2].replace(/\\(.)/g, "$1")
      : (plain[3] ?? "").trim();
  } catch {
    if (!plain) return undefined;
    return plain[2] !== undefined
      ? plain[2].replace(/\\(.)/g, "$1")
      : (plain[3] ?? "").trim();
  }
}

/** Build a safe download disposition with an ASCII fallback and UTF-8 name. */
export function binaryContentDisposition(filename: string): string {
  const fallback = filename.replace(/[\u0000-\u001f\u007f-\uffff%"\\]/g, "_");
  let encoded: string;
  try {
    encoded = encodeURIComponent(filename).replace(
      /['()*]/g,
      (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`,
    );
  } catch {
    // Lone surrogates cannot be percent-encoded; the ASCII filename remains
    // safe and readable enough to identify the download.
    return `attachment; filename="${fallback}"`;
  }
  return `attachment; filename="${fallback}"; filename*=UTF-8''${encoded}`;
}

export interface BinaryEnvelopeData extends Record<string, unknown> {
  $binary: true;
  mimeType: string;
  filename?: string;
  /** Plaintext byte length (before base64). */
  sizeBytes: number;
  /** 0x-prefixed SHA-256 of the plaintext bytes. */
  contentHash: `0x${string}`;
  encoding: typeof BINARY_ENCODING;
  content: string;
  /** Free-form caller metadata (e.g. a description). Omitted when absent. */
  metadata?: unknown;
}

/** Build the `data` record for a binary envelope (does not hash — see ingest). */
export function buildBinaryEnvelopeData(params: {
  bytes: Uint8Array;
  mimeType: string;
  filename?: string;
  contentHash: `0x${string}`;
  metadata?: unknown;
}): BinaryEnvelopeData {
  return {
    $binary: true,
    mimeType: params.mimeType,
    ...(params.filename ? { filename: params.filename } : {}),
    sizeBytes: params.bytes.length,
    contentHash: params.contentHash,
    encoding: BINARY_ENCODING,
    content: bytesToBase64(params.bytes),
    ...(params.metadata !== undefined ? { metadata: params.metadata } : {}),
  };
}

export function isBinaryEnvelope(
  envelope: Pick<DataFileEnvelope, "data">,
): boolean {
  const data = envelope.data as Record<string, unknown> | undefined;
  return data?.[BINARY_MARKER] === true;
}

export interface DecodedBinary {
  bytes: Uint8Array;
  mimeType: string;
  filename?: string;
  metadata?: unknown;
}

/** Decode a binary envelope back to raw bytes for serving over HTTP. */
export function decodeBinaryEnvelope(
  envelope: Pick<DataFileEnvelope, "data">,
): DecodedBinary {
  const data = envelope.data as unknown as BinaryEnvelopeData;
  if (data?.[BINARY_MARKER] !== true || typeof data.content !== "string") {
    throw new Error("Envelope does not contain binary data");
  }
  return {
    bytes: base64ToBytes(data.content),
    mimeType:
      typeof data.mimeType === "string"
        ? data.mimeType
        : "application/octet-stream",
    filename: typeof data.filename === "string" ? data.filename : undefined,
    metadata: data.metadata,
  };
}

/**
 * Parse a free-form metadata header value. Best-effort: a value that parses as
 * JSON is stored as the parsed value (object/array/etc); anything else is kept
 * as a plain string (so a bare description "just works"). Returns undefined for
 * absent/blank input.
 */
export function parseMetadataHeader(value: string | null): unknown {
  if (value === null) return undefined;
  const trimmed = value.trim();
  if (trimmed === "") return undefined;
  try {
    return JSON.parse(trimmed);
  } catch {
    return value;
  }
}

/** Serialize metadata for an HTTP response header (string as-is, else JSON). */
export function stringifyMetadataHeader(metadata: unknown): string {
  return typeof metadata === "string" ? metadata : JSON.stringify(metadata);
}

/** 0x-prefixed SHA-256 hex of the given bytes (Web Crypto, browser + node). */
export async function sha256Hex(bytes: Uint8Array): Promise<`0x${string}`> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    bytes as unknown as BufferSource,
  );
  return ("0x" + bytesToHex(new Uint8Array(digest))) as `0x${string}`;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

const BASE64_CHUNK = 0x8000;

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += BASE64_CHUNK) {
    const chunk = bytes.subarray(i, i + BASE64_CHUNK);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

export function base64ToBytes(base64: string): Uint8Array {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}
