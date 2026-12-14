// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Which Personal Servers have Vana Account's owner page in front of them in this process, and the one way a step of the
// kit gets a grant from such a server in Account entry: the app pushes its request to Account, the owner approves on
// Account's page, the page posts to the Personal Server, and the app redeems the code at the token endpoint
// (vana-account-grant.ts). A step that has no page for its server stops as "not run" with the reason; it never opens the
// owner's session with its own POST (vana-kit-session-ledger.ts blocks that call in Account entry).
import { ProductAnswer, stop } from "@pdpp/conformance-suite";
import { accountGrant } from "./vana-account-grant.ts";
import { entryMode } from "./vana-ltrp1.ts";
import type { OwnerPage, PageReview } from "./vana-ps-page.ts";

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
  const outcome = await accountGrant(
    { page, http, tokenEndpoint: `${baseUrl.replace(/\/$/u, "")}/pdpp/v1/token` },
    { server: baseUrl, parameters, verifier }
  );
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
