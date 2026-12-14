// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Which Personal Servers have Vana Account's owner page in front of them in this process, and the one way a step of the
// kit gets a grant from such a server in Account entry: the app pushes its request to Account, the owner approves on
// Account's page, the page posts to the Personal Server, and the app redeems the code at the token endpoint
// (vana-account-grant.ts). A step that has no page for its server stops as "not run" with the reason; it never opens the
// owner's session with its own POST (vana-kit-session-ledger.ts blocks that call in Account entry).
import { appendFileSync } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { ProductAnswer, stop } from "@pdpp/conformance-suite";
import { accountGrant } from "./vana-account-grant.ts";
import { entryMode } from "./vana-ltrp1.ts";
import { OwnerPage, type PageReview } from "./vana-ps-page.ts";

type Json = Record<string, unknown>;
type Fetch = typeof fetch;

/** True when this run enters through Vana Account (PDPP_VANA_ENTRY=account); the default setup is not touched. */
export const inAccountEntry = (): boolean => entryMode() === "account";

const pages = new Map<string, OwnerPage>();
const originOf = (url: string): string => new URL(url).origin;

/** The owner page of the server this process runs a case against (the measured server, or a disposable one). */
export function registerOwnerPage(page: OwnerPage): void {
  pages.set(page.personalServerOrigin, page);
}

export function unregisterOwnerPage(serverOrigin: string): void {
  pages.delete(originOf(serverOrigin));
}

export function ownerPageFor(baseUrl: string): OwnerPage | undefined {
  return pages.get(originOf(baseUrl));
}

export interface AccountIssued {
  /** The token endpoint's whole answer. */
  readonly response: Json;
  readonly status: number;
  readonly token: string;
  readonly refreshToken?: string;
  readonly grantId?: string;
  readonly review: PageReview;
}

/**
 * A grant a step of the kit needs as a tool (a client token to read with), obtained the way an app obtains it. The
 * request is the client's authorization request (client_id, redirect_uri, PKCE challenge, one authorization detail).
 * Stops the case as "not run" when Account's page cannot be used for the request, naming why; a refusal the product
 * gave is kept on the case's exchanges by the page.
 */
export async function grantThroughAccount(
  baseUrl: string,
  http: Fetch,
  parameters: Json,
  verifier: string,
  step: string
): Promise<AccountIssued> {
  const page = ownerPageFor(baseUrl);
  if (!page) {
    throw stop.control(
      "account-entry.owner-page",
      `Vana Account's owner page in front of ${originOf(baseUrl)} (${step}); the kit does not open the owner's session itself in Account entry`
    );
  }
  const startedAt = Date.now();
  const outcome = await accountGrant(
    { page, http, tokenEndpoint: `${baseUrl.replace(/\/$/u, "")}/pdpp/v1/token` },
    { server: baseUrl, parameters, verifier }
  );
  const dir = process.env.PDPP_VANA_PAGE_DIR;
  if (dir) {
    try {
      appendFileSync(join(dir, "page-times.jsonl"), `${JSON.stringify({ at: new Date().toISOString(), step: "grant", ms: Date.now() - startedAt })}\n`);
    } catch {
      // A timing line is never worth a request.
    }
  }
  if (dir) {
    try {
      const detail =
        outcome.kind === "unreachable"
          ? outcome.reason
          : outcome.kind === "answered"
            ? JSON.stringify(outcome.decision)
            : outcome.kind === "declined"
              ? outcome.callback
              : "";
      appendFileSync(join(dir, "page-times.jsonl"), `${JSON.stringify({ at: new Date().toISOString(), step: "grant-outcome", kind: outcome.kind, detail: detail.slice(0, 1800) })}\n`);
    } catch {
      // A diagnostic line is never worth a request.
    }
  }
  switch (outcome.kind) {
    case "granted": {
      const body = outcome.token?.body ?? {};
      if (!outcome.accessToken) {
        throw new ProductAnswer("authorization.exchange", {
          status: outcome.token?.response.status ?? 0,
          request: { method: "POST", url: `${baseUrl}/pdpp/v1/token` },
        });
      }
      return {
        response: body,
        status: outcome.token?.response.status ?? 200,
        token: outcome.accessToken,
        ...(outcome.refreshToken ? { refreshToken: outcome.refreshToken } : {}),
        ...(outcome.grantId ? { grantId: outcome.grantId } : {}),
        review: outcome.review,
      };
    }
    case "declined":
      throw stop.control("account-entry.approve", `${step}: Account sent the app back with ${outcome.error ?? "no code"}`);
    case "answered": {
      const { decision } = outcome;
      if (decision.kind === "answered") {
        throw new ProductAnswer("authorization.approve", {
          status: decision.status,
          ...(decision.request ? { request: { method: decision.request.method, url: decision.request.url } } : {}),
        });
      }
      throw stop.control("account-entry.approve", `${step}: Account's page gave no decision the app could use (${decision.kind})`);
    }
    case "unreachable":
      // Account's refusal of the app's pushed request, with its status and typed error, is the answer the app got.
      if (outcome.pushRefusal) {
        throw new ProductAnswer("authorization.submit", {
          status: outcome.pushRefusal.status,
          ...(outcome.pushRefusal.errorCode ? { body: { error: outcome.pushRefusal.errorCode } } : {}),
          request: { method: "POST", url: `${process.env.PDPP_VANA_ACCOUNT_URL ?? ""}/api/pdpp/par` },
        });
      }
      throw stop.control("account-entry.push", `${step}: ${outcome.reason}`);
  }
}

/** The grant a token answer names (authorization_details[].grant.grant_id), or "" when it names none. */
export function grantIdOfToken(response: Json): string {
  const details = Array.isArray(response.authorization_details) ? response.authorization_details : [];
  for (const detail of details) {
    const grant = (detail as Json | null)?.grant;
    const id = typeof grant === "object" && grant !== null ? (grant as Json).grant_id : undefined;
    if (typeof id === "string" && id) return id;
  }
  return "";
}

/**
 * Make `only` the owner's Personal Server at the Gateway fake: the file's `only` lines are replaced by one for it, or
 * removed (null) so the measured server is the owner's again. Account asks the Gateway for the owner's server each time its
 * page loads, so the choice is made just before a request is opened.
 */
export async function selectGatewayServer(file: string, only: string | null): Promise<void> {
  const kept = (await readFile(file, "utf8").catch(() => ""))
    .split("\n")
    .filter((line) => line && !line.startsWith("only "));
  const lines = only === null ? kept : [...kept, `only ${only}`];
  await writeFile(file, lines.length ? `${lines.join("\n")}\n` : "");
}

/** Take `origin` out of the Gateway fake's origins file; the other lines stay. */
export async function unlistOrigin(file: string, origin: string): Promise<void> {
  const lines = (await readFile(file, "utf8").catch(() => ""))
    .split("\n")
    .filter((line) => line && line !== origin && line !== `only ${origin}`);
  await writeFile(file, lines.length ? `${lines.join("\n")}\n` : "");
}

/**
 * Account's page in front of a throwaway server the kit started itself (a lifecycle server), as for the measured one: the
 * Gateway fake lists the server alone for the owner while it runs, and an owner page for it is registered. Undefined when
 * the run has no Account to put in front of it. `release` takes both away.
 */
export async function frontServerWithAccount(
  baseUrl: string,
  label: string,
  env: NodeJS.ProcessEnv = process.env
): Promise<{ readonly release: () => Promise<void> } | undefined> {
  const accountOrigin = env.PDPP_VANA_ACCOUNT_URL;
  const sessionCookie = env.PDPP_VANA_ACCOUNT_SESSION;
  const ownerKey = env.PDPP_VANA_OWNER_KEY;
  const checkout = env.PDPP_VANA_ACCOUNT_CHECKOUT;
  const origins = env.PDPP_VANA_GATEWAY_ORIGINS_FILE;
  if (!(accountOrigin && sessionCookie && ownerKey && checkout && origins)) return undefined;
  const page = new OwnerPage({
    select: () => selectGatewayServer(origins, baseUrl),
    accountOrigin,
    checkout,
    ownerKey,
    personalServerOrigin: baseUrl,
    sessionCookie,
    ...(env.PDPP_VANA_PAGE_DIR ? { artifactDir: join(env.PDPP_VANA_PAGE_DIR, label.replace(/[^A-Za-z0-9.]+/gu, "-")) } : {}),
  });
  registerOwnerPage(page);
  return {
    release: async () => {
      unregisterOwnerPage(baseUrl);
      try {
        await unlistOrigin(origins, baseUrl);
      } finally {
        await page.close();
      }
    },
  };
}

/**
 * A step that would open the owner's session with the kit's own POST /pdpp/v1/authorize stops here, before the call, in
 * Account entry: the case ends as "not run" and names the step. (The ledger blocks the call as well, but a step that wraps
 * its calls in adapterStep would read the block as a transport failure and report "answered with no response".)
 */
export function refuseKitOwnerSession(step: string): void {
  if (!inAccountEntry()) return;
  throw stop.control(
    "account-entry.owner-session",
    `${step}: this step opens the owner's session with the kit's own POST /pdpp/v1/authorize, and in Account entry the owner's session is opened by Account's page; there is no route through Account for it`
  );
}
