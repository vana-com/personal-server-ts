// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// URL-hosted client identity (Core Section 6, clauses 6.1-2 and 6.1-4), observed through the server's own
// authorization endpoint.
//
// The server fetches a `client_id` document exactly as it does in production: HTTPS only, public addresses only,
// no redirect (packages/server/src/pdpp/client-document-fetch.ts). A loopback host or a private address is refused
// before any request leaves, so the suite's own 127.0.0.1 document host can never be fetched. A document is
// therefore served from this machine through a public HTTPS tunnel the run opens, and the server reaches it over
// the public internet with a CA-valid certificate. The server needs no hook, no allowed host and no test trust.
//
// The tunnel is off unless the launch names a tunnel program in PDPP_VANA_CLIENT_DOCUMENT_TUNNEL (for example
// `cloudflared`, which opens a Quick Tunnel to a local port). With none named, neither member is supplied and the
// cases read Not run naming `offerUrlHostedClientIdentity`, as before.
//
// What the run reports is observed, never decided here: the status and error of the server's reply to the
// authorization request, and whether this document host saw the server's own GET for the document. Nothing here
// maps one error code to another.

import { createHash } from "node:crypto";
import { type ChildProcess, spawn } from "node:child_process";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import type { TargetAdapter } from "@pdpp/conformance-suite";
import { pdppRequest } from "@pdpp/conformance-suite";

type Offer = Parameters<NonNullable<TargetAdapter["offerUrlHostedClientIdentity"]>>[0];
type Outcome = NonNullable<Awaited<ReturnType<NonNullable<TargetAdapter["offerUrlHostedClientIdentity"]>>>>;
type Hosted = NonNullable<Awaited<ReturnType<NonNullable<TargetAdapter["openUrlHostedClientDocument"]>>>>;

const PKCE_VERIFIER = "pdpp-conformance-verifier-0000000000000000000000000000";
const PKCE_CHALLENGE = createHash("sha256").update(PKCE_VERIFIER).digest("base64url");
const QUICK_TUNNEL_URL = /https:\/\/[a-z0-9-]+\.trycloudflare\.com/u;
const PROBE_HEADER = "x-conformance-readiness-probe";
const TUNNEL_READY_MS = 45_000;

/** One local document server and the public tunnel in front of it. */
export interface DocumentHost {
  readonly close: () => Promise<void>;
  /** Requests for a document path that the run's own readiness probe did not make. */
  readonly fetches: (path: string) => number;
  readonly publish: (body: string) => { readonly path: string; readonly set: (body: string) => void; readonly drop: () => void };
  readonly publicOrigin: string;
}

function listen(server: Server): Promise<number> {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port));
  });
}

export async function openDocumentHost(tunnelCommand: string): Promise<DocumentHost> {
  const documents = new Map<string, string>();
  const seen: string[] = [];
  const server = createServer((request, response) => {
    const path = new URL(request.url ?? "/", "http://local").pathname;
    const probe = request.headers[PROBE_HEADER] !== undefined;
    if (path === "/ready") {
      response.writeHead(200).end("ready");
      return;
    }
    const body = documents.get(path);
    if (request.method === "GET" && !probe) seen.push(path);
    if (body === undefined) {
      response.writeHead(404).end();
      return;
    }
    response.writeHead(200, { "content-type": "application/json" }).end(body);
  });
  const port = await listen(server);
  let child: ChildProcess | undefined;
  const closeAll = async () => {
    child?.kill("SIGTERM");
    await new Promise<void>((done) => server.close(() => done()));
  };
  try {
    child = spawn(tunnelCommand, ["tunnel", "--url", `http://127.0.0.1:${port}`, "--no-autoupdate"], {
      stdio: ["ignore", "ignore", "pipe"],
    });
    const tunnel = child;
    const origin = await new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("The document tunnel gave no public address in time")), TUNNEL_READY_MS);
      let text = "";
      tunnel.stderr?.on("data", (chunk: Buffer) => {
        text += chunk.toString("utf8");
        const found = QUICK_TUNNEL_URL.exec(text)?.[0];
        if (found) {
          clearTimeout(timer);
          resolve(found);
        }
      });
      tunnel.once("error", reject);
      tunnel.once("close", () => reject(new Error("The document tunnel exited before it opened")));
    });
    // The public name can take a few seconds to resolve. Wait until this machine's resolver reaches the document
    // server through it, so the server's own fetch is not the first lookup of a new name.
    const deadline = Date.now() + TUNNEL_READY_MS;
    for (;;) {
      const ok = await fetch(`${origin}/ready`, { headers: { [PROBE_HEADER]: "1" } })
        .then((reply) => reply.status === 200)
        .catch(() => false);
      if (ok) break;
      if (Date.now() > deadline) throw new Error("The document tunnel did not become reachable");
      await new Promise((done) => setTimeout(done, 1000));
    }
    let next = 0;
    return {
      publicOrigin: origin,
      fetches: (path) => seen.filter((entry) => entry === path).length,
      publish: (body) => {
        const path = `/client-metadata-${++next}.json`;
        documents.set(path, body);
        return { path, set: (value) => void documents.set(path, value), drop: () => void documents.delete(path) };
      },
      close: closeAll,
    };
  } catch (error) {
    await closeAll();
    throw error;
  }
}

/**
 * A document host for one case, or none when two tunnel opens in a row fail. With none, the case runs without a hosted
 * client and the records that need one read Not run naming that input, instead of the whole case ending in an error.
 */
export async function openDocumentHostOrNone(tunnelCommand: string): Promise<DocumentHost | undefined> {
  for (let attempt = 1; attempt <= 2; attempt += 1) {
    try {
      return await openDocumentHost(tunnelCommand);
    } catch {
      // A Quick Tunnel that did not open or become reachable this time; the next attempt opens a new one.
    }
  }
  return undefined;
}

function errorCodeOf(body: unknown): string | undefined {
  const error = typeof body === "object" && body !== null ? (body as { error?: unknown }).error : undefined;
  if (typeof error === "string") return error;
  const code = typeof error === "object" && error !== null ? (error as { code?: unknown }).code : undefined;
  return typeof code === "string" ? code : undefined;
}

export interface HostedIdentityOptions {
  readonly baseUrl: string;
  readonly ownerToken: () => Promise<string | null>;
  readonly purposeCode: string;
  readonly sourceId: string;
  readonly stream: { readonly name: string; readonly fields: readonly string[] };
  /** The tunnel program the launch named, if any. */
  readonly tunnelCommand: string | undefined;
}

/** The two members, or none when the launch named no tunnel; `close` stops the host and tunnel if they were opened. */
export function vanaHostedClientIdentity(options: HostedIdentityOptions): {
  readonly close: () => Promise<void>;
  readonly members: Pick<TargetAdapter, "offerUrlHostedClientIdentity" | "openUrlHostedClientDocument">;
} {
  const { tunnelCommand } = options;
  if (!tunnelCommand) return { members: {}, close: async () => {} };

  // A Quick Tunnel can fail to open or become reachable for a moment (many runs open one at once). A failed open is
  // not kept: the next case that needs the document host opens a new tunnel, so one failure does not leave every later
  // hosted-identity case in the run without a document.
  let opening: Promise<DocumentHost> | undefined;
  const host = () => {
    const started = (opening ??= openDocumentHost(tunnelCommand));
    started.catch(() => {
      if (opening === started) opening = undefined;
    });
    return started;
  };

  const offer = async (request: Offer): Promise<Outcome | null> => {
    const owner = await options.ownerToken();
    if (!owner) return null;
    // No tunnel, no public document: the identity cannot be offered, which the suite reports as the missing hook.
    const document = await host().catch(() => undefined);
    if (!document) return null;
    const path = new URL(request.documentUrl).pathname;
    const before = document.fetches(path);
    const reply = await pdppRequest(options.baseUrl, "/pdpp/v1/authorize", {
      method: "POST",
      token: owner,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        client_id: request.documentUrl,
        redirect_uri: request.redirectUri,
        code_challenge: PKCE_CHALLENGE,
        code_challenge_method: "S256",
        authorization_details: [
          {
            type: "https://pdpp.dev/data-access",
            source: { id: options.sourceId },
            purpose_code: options.purposeCode,
            access_mode: "continuous",
            streams: [{ name: options.stream.name, fields: [...options.stream.fields] }],
          },
        ],
      }),
    });
    const errorCode = errorCodeOf(reply.json);
    const accepted = reply.status === 201 && typeof (reply.json as { session_id?: unknown } | undefined)?.session_id === "string";
    return {
      accepted,
      body: reply.json,
      documentFetched: document.fetches(path) > before,
      // Local admission policy answers `unauthorized_client` before any fetch; it is not a refusal of the identity form.
      ...(errorCode === "unauthorized_client" && { policyDenied: true }),
      ...(errorCode && { errorCode }),
      request: reply.evidence.request,
      status: reply.status,
    };
  };

  const open = async (): Promise<Hosted | null> => {
    const document = await host().catch(() => undefined);
    if (!document) return null;
    const published = document.publish("");
    const url = `${document.publicOrigin}${published.path}`;
    return {
      url,
      setBody: (body) => published.set(body),
      close: async () => {
        published.drop();
      },
    };
  };

  return {
    members: { offerUrlHostedClientIdentity: offer, openUrlHostedClientDocument: open },
    close: async () => {
      const started = opening;
      opening = undefined;
      await (await started?.catch(() => undefined))?.close();
    },
  };
}

/** The host name of a public origin: what the server's admission policy names (`urlHostedClientHosts`). */
export function hostOf(origin: string): string {
  return new URL(origin).hostname;
}

/** The three hosted client identities AS-50a and AS-50b judge. Only identifiers: the documents live on the host. */
export interface HostedClientIds {
  readonly valid: string;
  readonly invalid: string;
  readonly policyDenied: string;
}

/**
 * Publish the client ID metadata documents of the three identities on the document host.
 * - valid: a document whose `client_id` is its own URL and whose redirect URIs name `redirectUri`.
 * - invalid: a document that answers, but whose `client_id` is another URL than the one fetched (Core 6.1-4 mismatch).
 * - policy denied: a client ID on a host the server's admission policy does not list. It is never fetched, so no
 *   document exists for it; the server denies it by its own local policy.
 */
export function publishHostedClients(document: DocumentHost, redirectUri: string): HostedClientIds {
  const document_ = (clientId: string) => JSON.stringify({ client_id: clientId, redirect_uris: [redirectUri], client_name: "Conformance hosted client" });
  const url = (published: { readonly path: string }) => `${document.publicOrigin}${published.path}`;
  const valid = document.publish("");
  const invalid = document.publish("");
  const validUrl = url(valid);
  valid.set(document_(validUrl));
  invalid.set(document_(validUrl));
  return { valid: validUrl, invalid: url(invalid), policyDenied: "https://not-admitted.conformance.invalid/client-metadata.json" };
}
