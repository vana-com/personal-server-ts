// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// "Account entry": the client's authorization request and the owner's review take the route a real app and its owner
// take through Vana Account, instead of the Personal Server's own authorization routes.
//
//   client   POST Account /api/pdpp/par            the pushed request (RFC 9126); the answer is request_uri
//   owner    GET  Account /pdpp/authorize          Account's page claims the pushed request for the owner
//            POST Personal Server /pdpp/v1/authorize   the owner's page opens the server session for the same request
//            GET/POST Account /api/pdpp-consent/:session/review|approve|deny   the owner's review and decision
//   client   POST Account /api/pdpp/par/complete   Account ends the request: the redirect with code or error, state,
//                                                   iss, resource and a signed handoff; this redirect is the client's answer
//
// Every call goes through the run's fetch, so the recorder keeps each request and response with the case that runs.
// An Account refusal is returned as its status and body; nothing here maps it to another answer.
//
// Mode: env PDPP_VANA_ENTRY=account, else the "entry" member of conformance/vana-entry.json (the remote check runner
// passes no environment, so the run reads its mode from this file). The default is the Personal Server's own routes.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { SELECTION_FIXTURE } from "@pdpp/conformance-suite";
import type { Flow, Opened, VanaPrivacyConfig } from "./vana-ps-privacy.ts";
import { ownerHeadersFor } from "./vana-w4-acc-b.ts";

type Fetch = typeof fetch;
type Json = Record<string, unknown>;

export type EntryMode = "personal-server" | "account";
export interface AccountEntry {
  readonly origin: string;
  readonly sessionCookie: string;
}

const ENTRY_FILE = new URL("../vana-entry.json", import.meta.url);
const DATA_ACCESS_TYPE = "https://pdpp.dev/data-access";

const object = (value: unknown): Json =>
  typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : {};
const text = (value: unknown): string | undefined => (typeof value === "string" && value.length > 0 ? value : undefined);
const readJson = async (response: Response): Promise<unknown> => await response.clone().json().catch(() => undefined);

function entryFileMode(file: URL): unknown {
  try {
    return object(JSON.parse(readFileSync(file, "utf8"))).entry;
  } catch {
    return undefined;
  }
}

/** The entry mode of this run: the environment first, then the kit's config file, else the Personal Server's routes. */
export function entryMode(env: NodeJS.ProcessEnv = process.env, file: URL = ENTRY_FILE): EntryMode {
  const chosen = env.PDPP_VANA_ENTRY ?? entryFileMode(file);
  return chosen === "account" ? "account" : "personal-server";
}

/**
 * Account's origin and the owner's session, when the run uses Account entry; undefined in the default mode. A run that
 * asks for Account entry without an Account to use stops here rather than measure the other route under this name.
 */
export function accountEntry(env: NodeJS.ProcessEnv = process.env, file: URL = ENTRY_FILE): AccountEntry | undefined {
  if (entryMode(env, file) !== "account") {
    return;
  }
  const origin = env.PDPP_VANA_ACCOUNT_URL;
  const sessionCookie = env.PDPP_VANA_ACCOUNT_SESSION;
  if (!(origin && sessionCookie)) {
    throw new Error("Account entry needs PDPP_VANA_ACCOUNT_URL and PDPP_VANA_ACCOUNT_SESSION; this run has no Account.");
  }
  return { origin, sessionCookie };
}

/** The pushed request for one stream of the fixture source, as the privacy fixture's client sends it. */
export function pushedRequestBody(
  config: VanaPrivacyConfig,
  input: {
    readonly challenge: string;
    readonly state: string;
    readonly stream: string;
    readonly redirectUri: string;
    /** The stream's whole entry, when the request names more than its fields. */
    readonly entry?: Json;
  }
): Json {
  return {
    client_id: config.clientId,
    redirect_uri: input.redirectUri,
    state: input.state,
    requests: [
      {
        source_id: SELECTION_FIXTURE.source,
        code_challenge: input.challenge,
        code_challenge_method: "S256",
        authorization_details: [
          {
            type: DATA_ACCESS_TYPE,
            source: { id: SELECTION_FIXTURE.source },
            purpose_code: config.purposeCode,
            access_mode: "continuous",
            streams: [input.entry ?? { name: input.stream, fields: [SELECTION_FIXTURE.floor] }],
          },
        ],
      },
    ],
  };
}

/** What Account's refusal of a pushed request says to the client: its status and OAuth error, as Account answered. */
export function parRefusal(status: number, body: unknown): { status: number; errorCode?: string } | undefined {
  if (status < 400 || status >= 500) {
    return;
  }
  const code = object(body).error;
  return { status, ...(typeof code === "string" ? { errorCode: code } : {}) };
}

export interface AccountFlowOptions {
  /** The client state of every paired run, so the callback state is the one the client sent. */
  readonly state: string;
}

/** One authorization of the synthetic client and its owner, through Account. The session members match `Flow`. */
export class AccountFlow {
  readonly #requests = new Map<string, { requestUri: string }>();
  constructor(
    private readonly ps: Flow,
    private readonly config: VanaPrivacyConfig,
    private readonly http: Fetch,
    private readonly account: AccountEntry,
    private readonly options: AccountFlowOptions
  ) {}

  /** The client's pushed request alone, answered as Account answers it (Account limits pushes; a limit is waited out). */
  async push(
    stream: string,
    redirectUri: string = this.config.redirectUri,
    extra: Json = {},
    entry?: Json
  ): Promise<{ response: Response; body: Json }> {
    const body = {
      ...extra,
      ...pushedRequestBody(this.config, {
        challenge: createChallenge(this.ps.verifier),
        state: this.options.state,
        stream,
        redirectUri,
        ...(entry ? { entry } : {}),
      }),
    };
    let response: Response | undefined;
    for (let attempt = 0; attempt < 4; attempt += 1) {
      // biome-ignore lint/performance/noAwaitInLoops: Account limits pushes per minute; a limited push is waited out
      response = await this.http(`${this.account.origin}/api/pdpp/par`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      if (response.status !== 429) {
        break;
      }
      const wait = Number(response.headers.get("retry-after") ?? "5");
      await new Promise((resolve) => setTimeout(resolve, Math.min(Math.max(wait, 1), 65) * 1000));
    }
    if (!response) {
      throw new Error("Account entry: no pushed-request attempt was made.");
    }
    return { response, body: object(await readJson(response)) };
  }

  /**
   * Account's page and completion route are reached at the origin the owner's browser uses (`localhost`, as the owner
   * page does): completion accepts only a request whose Origin is Account's own, and Account names itself that way.
   */
  private get pageOrigin(): string {
    const origin = new URL(this.account.origin);
    origin.hostname = "localhost";
    return origin.origin;
  }

  /**
   * The front-channel page a pushed request names, requested with no owner session and no cookie. `extra` is added to the
   * query. The answer is returned as Account gave it, a redirect left unfollowed. `HEAD` asks for the same answer without
   * its body (RFC 9110 section 9.3.2): the same status and headers, for a page whose body the report cannot keep whole.
   */
  async authorizePage(requestUri: string, extra: Record<string, string> = {}, method: "GET" | "HEAD" = "GET"): Promise<Response> {
    const query = new URLSearchParams({ client_id: this.config.clientId, request_uri: requestUri, ...extra });
    return await this.http(`${this.pageOrigin}/pdpp/authorize?${query.toString()}`, { method, redirect: "manual" });
  }

  private ownerHeaders(url: string, owner: string): Record<string, string> {
    return ownerHeadersFor(new URL(url), this.account, owner);
  }

  /**
   * The client's request: pushed to Account. When Account takes it, the owner's page claims it and opens the server
   * session for it. `response` is Account's answer to the push; a server refusal of the session is `ownerSide`.
   */
  async open(stream: string, redirectUri: string = this.config.redirectUri, extra: Json = {}, entry?: Json): Promise<Opened> {
    // The client's request is the push: its answer is the recorded exchange the client saw.
    const pushed = {
      ...(await this.push(stream, redirectUri, extra, entry)),
      recorded: { method: "POST", url: `${this.account.origin}/api/pdpp/par` },
    };
    const requestUri = text(pushed.body.request_uri);
    if (pushed.response.status !== 201 || !requestUri) {
      return pushed;
    }
    await this.http(
      `${this.pageOrigin}/pdpp/authorize?client_id=${encodeURIComponent(this.config.clientId)}&request_uri=${encodeURIComponent(requestUri)}`,
      { headers: { cookie: `vana_account_session=${this.account.sessionCookie}` }, redirect: "manual" }
    );
    const session = await this.ps.open(stream, redirectUri, {}, entry);
    if (!session.sessionId) {
      return { ...pushed, ownerSide: { response: session.response, body: session.body } };
    }
    this.#requests.set(session.sessionId, { requestUri });
    return { ...pushed, sessionId: session.sessionId };
  }

  /** The owner's review on Account's consent route. A refusal is the answer. */
  async review(sessionId: string): Promise<{ status: number; body: Json }> {
    const url = `${this.account.origin}/api/pdpp-consent/${encodeURIComponent(sessionId)}/review`;
    const response = await this.http(url, {
      headers: this.ownerHeaders(url, await this.ps.owner()),
      redirect: "manual",
    });
    return { status: response.status, body: object(await readJson(response)) };
  }

  private async decide(sessionId: string, path: "approve" | "deny", body: Json): Promise<Response> {
    const url = `${this.account.origin}/api/pdpp-consent/${encodeURIComponent(sessionId)}/${path}`;
    return await this.http(url, {
      method: "POST",
      headers: { ...this.ownerHeaders(url, await this.ps.owner()), "content-type": "application/json" },
      redirect: "manual",
      body: JSON.stringify(body),
    });
  }

  /** Account ends the pushed request; the redirect it builds for the app is the client's answer. */
  private async complete(sessionId: string, result: { code: string } | { error: "access_denied" }): Promise<string | undefined> {
    const pushed = this.#requests.get(sessionId);
    if (!pushed) {
      return;
    }
    const response = await this.http(`${this.pageOrigin}/api/pdpp/par/complete`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: this.pageOrigin,
        cookie: `vana_account_session=${this.account.sessionCookie}`,
      },
      body: JSON.stringify({
        client_id: this.config.clientId,
        request_uri: pushed.requestUri,
        resource: new URL(this.config.baseUrl).origin,
        results: [{ source_id: SELECTION_FIXTURE.source, ...result }],
      }),
    });
    return text(object(await readJson(response)).redirect_to);
  }

  /** The owner's denial on Account's route, then Account's completion: the client's refusal redirect. */
  async deny(sessionId: string): Promise<string | undefined> {
    const denied = await this.decide(sessionId, "deny", {});
    return denied.ok ? await this.complete(sessionId, { error: "access_denied" }) : undefined;
  }

  /** The owner's approval on Account's route, then Account's completion: the client's redirect carrying the code. */
  async approve(sessionId: string, digest: string): Promise<string | undefined> {
    const approved = await this.decide(sessionId, "approve", { review_digest: digest });
    const code = approved.ok ? text(object(await readJson(approved)).redirect_uri) : undefined;
    const issued = code ? new URL(code).searchParams.get("code") : null;
    return issued ? await this.complete(sessionId, { code: issued }) : undefined;
  }

  /** The client's redemption of a code at the Personal Server named in the redirect. */
  redeem(code: string, withVerifier: boolean) {
    return this.ps.redeem(code, withVerifier);
  }
}

function createChallenge(verifier: string): string {
  return createHash("sha256").update(verifier).digest("base64url");
}
