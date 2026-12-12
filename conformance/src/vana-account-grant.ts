/**
 * One grant the way a deployed Vana client gets it: the client pushes its request to Vana Account, the owner's step
 * happens on Account's own page (headless browser, Account's test signer with the server's owner wallet, the Account
 * session scripts/vana-account.sh wrote), Account completes the pushed request and sends the browser to the client's
 * callback, and the client redeems the code at the Personal Server's token endpoint.
 *
 * Nothing here plays the owner's POST /pdpp/v1/authorize at the server. When Account cannot be used for a request,
 * the outcome is `unreachable` and the caller reports the record as not run (a harness input), never as a pass and
 * never by falling back to the server's owner-session route.
 *
 * Shared by the token family (n-lifekit), the fixture grant issuer (n-separated) and the authorization family.
 */
import type { AuthorizationOwnerChoice } from "@pdpp/conformance-suite";
import type { OwnerPage, PageDecision, PageReview } from "./vana-ps-page.ts";

type Json = Record<string, unknown>;
type Fetch = typeof fetch;

export interface AccountGrantDeps {
  /** The run's one OwnerPage (see accountOwnerPage below); it serialises pushes to stay inside Account's limit. */
  readonly page: OwnerPage;
  readonly http: Fetch;
  /** The Personal Server's token endpoint, as the metadata names it. */
  readonly tokenEndpoint: string;
}

export interface AccountGrantInput {
  /**
   * The authorization request as a client sends it: client_id, redirect_uri, state, code_challenge (S256), one
   * authorization_details entry naming source.id, optional client_display and ui_locales. Same shape as
   * OwnerPage.open / pushedRequestFrom (vana-ps-page.ts:394); Account's PAR takes one detail per source.
   */
  readonly parameters: Json;
  /** The PKCE verifier behind parameters.code_challenge; used only when the code is redeemed. */
  readonly verifier: string;
  /** The owner's choice on Account's page (narrowing, instance picks). Omitted: approve what the page shows. */
  readonly choice?: AuthorizationOwnerChoice;
  /** The owner's decision on the page. Default "approve". */
  readonly decision?: "approve" | "decline";
  /** Redeem the code at the token endpoint. Default true. */
  readonly redeem?: boolean;
}

export type AccountGrantOutcome =
  /** Approved on Account's page; Account sent the browser to the callback with a code; redeemed when asked. */
  | {
      readonly kind: "granted";
      readonly callback: string;
      readonly code: string;
      readonly review: PageReview;
      /** The token endpoint's answer, as given (absent when redeem is false). */
      readonly token?: { readonly response: Response; readonly body: Json };
      readonly accessToken?: string;
      readonly refreshToken?: string;
      /** The grant named by the approval, when the page's completion matched the callback (PageReview.completedGrantId). */
      readonly grantId?: string;
    }
  /** Declined on Account's page; the callback Account built (error=access_denied). */
  | { readonly kind: "declined"; readonly callback: string; readonly review: PageReview }
  /** The product answered and no grant resulted: the page or the server refused. This is the product's answer. */
  | { readonly kind: "answered"; readonly decision: PageDecision; readonly review: PageReview }
  /** Account could not be used for this request (push refused, page not reachable, choice not offered). */
  | {
      readonly kind: "unreachable";
      readonly reason: string;
      readonly pushRefusal?: { readonly status: number; readonly errorCode?: string };
    };

/** Push to Account, complete the owner's step in Account, return the grant (or why there is none). */
export async function accountGrant(deps: AccountGrantDeps, input: AccountGrantInput): Promise<AccountGrantOutcome> {
  void deps;
  void input;
  throw new Error("accountGrant: body not written yet (signature published 12-12 ~06:00Z)");
}
