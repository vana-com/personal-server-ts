/** Reads require a live request. A save only advances the checkpoint of a
 * source previously authorized on this sandbox's channel. */
import { randomBytes, createHmac, timingSafeEqual } from "node:crypto";
import type {
  Http2ServerRequest,
  Http2ServerResponse,
  IncomingHttpHeaders,
} from "node:http2";
import type { HostedReadAccess } from "@opendatalabs/personal-server-ts-core/hosted-read-access";
import type {
  HostedSourceId,
  HostedSourcePosition,
} from "@opendatalabs/personal-server-ts-core/hosted-stream-reader";
import { REQUEST_ID_HEADER } from "../contracts/index.js";
import {
  CutoverReadRefused,
  ReplicationReadRefused,
  signCutoverRead,
  signReplicationRead,
  signStorageRead,
  StorageReadRefused,
  type KeyDeriver,
  type ReadSession,
} from "../keys/index.js";
import {
  POSITION_PERMIT_HEADER,
  type PositionPage,
  parsePosition,
  parseSource,
} from "../contracts/person.js";
import { PositionLimit, type SaveResult } from "../state/positions.js";
import type { Report } from "./report.js";

const MAX_BODY_BYTES = 16 * 1024;

export interface CallbacksOptions {
  keys: KeyDeriver;
  storageUrl: string;
  gatewayUrl: string;
  /** Whose sandbox this is. Fixed when it was assigned. */
  person: Omit<ReadSession, "isLive">;
  listPositions(
    cursor: string | null,
    signal: AbortSignal,
  ): Promise<PositionPage>;
  loadPosition(
    source: HostedSourceId,
    signal: AbortSignal,
  ): Promise<HostedSourcePosition | null>;
  savePosition(
    position: HostedSourcePosition,
    signal: AbortSignal,
  ): SaveResult | Promise<SaveResult>;
  report: Report;
}

export interface Callbacks {
  /**
   * The request may read what `access` allows until the returned function is
   * called. A signature still being made is then not given out.
   */
  begin(
    requestId: string,
    access: HostedReadAccess,
    allowed?: () => boolean,
  ): () => void;
  handle(request: Http2ServerRequest, response: Http2ServerResponse): void;
}

interface Live {
  end: AbortController;
  allowed: () => boolean;
  access: HostedReadAccess;
}

export function createCallbacks(options: CallbacksOptions): Callbacks {
  const { keys, storageUrl, gatewayUrl, person, report } = options;
  const live = new Map<string, Live>();

  // No live request, grants or source names have to be retained for retries.
  const key = randomBytes(32);
  const permitFor = ({ connector, namespace }: HostedSourceId) =>
    createHmac("sha256", key)
      .update(JSON.stringify([connector, namespace]))
      .digest("base64url");

  async function answer(
    request: Http2ServerRequest,
  ): Promise<{ status: number; body?: unknown; isLive?: () => boolean }> {
    const closedSignal = () => {
      const closed = new AbortController();
      request.stream.once("close", () => closed.abort());
      if (request.stream.closed || request.stream.destroyed) closed.abort();
      return closed.signal;
    };
    if (request.method === "PUT" && request.url === "/v1/positions") {
      const position = parsePosition(await readJson(request));
      if (!position) return { status: 400 };
      const permit = Buffer.from(
        singleHeader(request.headers, POSITION_PERMIT_HEADER),
      );
      const expected = Buffer.from(permitFor(position));
      if (
        permit.length !== expected.length ||
        !timingSafeEqual(permit, expected)
      )
        return { status: 403 };
      const { status } = await options.savePosition(position, closedSignal());
      // Never give a saved value to a caller without a live grant.
      return { status: 200, body: status };
    }
    const id = singleHeader(request.headers, REQUEST_ID_HEADER);
    const asked = live.get(id);
    if (!asked) return { status: 403 };
    const { access } = asked;
    const session: ReadSession = {
      ...person,
      isLive: () => live.get(id) === asked && asked.allowed(),
    };
    const positionSignal = () =>
      AbortSignal.any([asked.end.signal, closedSignal()]);
    const body = await readJson(request);
    switch (`${request.method} ${request.url}`) {
      case "POST /v1/storage-reads/sign": {
        const uri = (body as { uri?: unknown } | null)?.uri;
        // The signer checks the shape of the path, `access` what it names.
        const allowsScope = () =>
          typeof uri === "string" && access.mayReadPath(uri);
        const signer = { keys, storageUrl, allowsScope };
        return {
          status: 200,
          isLive: session.isLive,
          body: await signStorageRead(signer, session, body),
        };
      }
      case "POST /v1/cutover-reads/sign":
        return {
          status: 200,
          isLive: session.isLive,
          body: await signCutoverRead({ keys, gatewayUrl }, session),
        };
      case "POST /v1/replication-reads/sign": {
        const allowsSource = access.mayReadSource;
        const signer = { keys, gatewayUrl, storageUrl, allowsSource };
        return {
          status: 200,
          isLive: session.isLive,
          body: await signReplicationRead(signer, session, body),
        };
      }
      case "POST /v1/positions/list": {
        const cursor = (body as { cursor?: unknown } | null)?.cursor;
        if (
          cursor !== null &&
          (typeof cursor !== "string" || cursor.length > 64)
        )
          return { status: 400 };
        if (!session.isLive()) return { status: 403 };
        const page = await options.listPositions(cursor, positionSignal());
        const sources = page.sources.filter((s) =>
          access.mayReadSource(s.connector),
        );
        return {
          status: 200,
          body: { sources, next: page.next },
          isLive: session.isLive,
        };
      }
      case "POST /v1/positions/load": {
        const source = parseSource(body);
        if (!source) return { status: 400 };
        if (!session.isLive() || !access.mayReadSource(source.connector))
          return { status: 403 };
        return {
          status: 200,
          body: {
            position: await options.loadPosition(source, positionSignal()),
            permit: permitFor(source),
          },
          isLive: session.isLive,
        };
      }
      default:
        return { status: 404 };
    }
  }

  return {
    begin(requestId, access, allowed = () => true) {
      live.get(requestId)?.end.abort();
      const entry: Live = { access, allowed, end: new AbortController() };
      live.set(requestId, entry);
      return () => {
        if (live.get(requestId) === entry) live.delete(requestId);
        entry.end.abort();
      };
    },

    handle(request, response) {
      response.on("error", () => undefined);
      void answer(request)
        .catch((error: unknown) => ({ status: statusOf(error) }))
        .then(
          (result: {
            status: number;
            body?: unknown;
            isLive?: () => boolean;
          }) => {
            if (result.isLive && !result.isLive()) result = { status: 403 };
            if (result.status >= 400)
              report("callback-refused", { status: result.status });
            if (response.stream.destroyed) return;
            response.writeHead(result.status, {
              ...(result.body === undefined
                ? {}
                : { "content-type": "application/json" }),
              "cache-control": "no-store",
            });
            response.end(
              result.body === undefined ? "" : JSON.stringify(result.body),
            );
          },
        )
        .catch(() => undefined);
    },
  };
}

class BadBody extends Error {}

function statusOf(error: unknown): number {
  if (
    error instanceof StorageReadRefused ||
    error instanceof CutoverReadRefused ||
    error instanceof ReplicationReadRefused
  )
    return 403;
  if (error instanceof PositionLimit) return 409;
  return error instanceof BadBody ? 400 : 503;
}

function singleHeader(headers: IncomingHttpHeaders, name: string): string {
  const value = headers[name];
  return typeof value === "string" ? value : "";
}

async function readJson(request: Http2ServerRequest): Promise<unknown> {
  const chunks: Buffer[] = [];
  let bytes = 0;
  for await (const chunk of request as AsyncIterable<Buffer>) {
    bytes += chunk.length;
    if (bytes > MAX_BODY_BYTES) throw new BadBody();
    chunks.push(chunk);
  }
  if (bytes === 0) return null;
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new BadBody();
  }
}
