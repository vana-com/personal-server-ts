// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Account entry: an owner's decision made on Account's consent route (the route the page's own script calls) does not end
// the client's pushed request by itself. On the page, the script then asks Account's completion route for the redirect to
// the app (it carries the app's state, the issuer and Account's handoff). This asks for the same redirect, so the client's
// answer is Account's, not the server's raw approval.

type Fetch = typeof fetch;

export interface AccountCompletion {
  /** Account's origin as the owner's browser reaches it (the host the page's own requests are made to). */
  readonly accountOrigin: string;
  readonly sessionCookie: string;
  /** The Personal Server's origin: the resource the app asked for. */
  readonly resource: string;
  readonly clientId: string;
  readonly requestUri: string;
  readonly sourceId: string;
}

/** Account names itself `localhost` to its own browser, and its completion route accepts only a request that says so. */
const browserOrigin = (origin: string): string => {
  const url = new URL(origin);
  url.hostname = "localhost";
  return url.origin;
};

/** The redirect Account's completion route gives for the owner's decision, or undefined when it gives none. */
export async function completeAtAccount(
  http: Fetch,
  completion: AccountCompletion,
  result: { readonly code: string } | { readonly error: "access_denied" }
): Promise<string | undefined> {
  const origin = browserOrigin(completion.accountOrigin);
  const response = await http(`${origin}/api/pdpp/par/complete`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin,
      cookie: `vana_account_session=${completion.sessionCookie}`,
    },
    body: JSON.stringify({
      client_id: completion.clientId,
      request_uri: completion.requestUri,
      resource: completion.resource,
      results: [{ source_id: completion.sourceId, ...result }],
    }),
  });
  const body = (await response.clone().json().catch(() => undefined)) as { redirect_to?: unknown } | undefined;
  return typeof body?.redirect_to === "string" ? body.redirect_to : undefined;
}

/**
 * The client's answer to an owner decision made on Account's consent route: the 302 the route's answer became
 * (`redirect_uri`), carried through Account's completion. Any other answer (a refusal) is returned as it was.
 */
export async function throughAccountCompletion(
  http: Fetch,
  completion: AccountCompletion,
  decision: "approve" | "deny",
  answer: Response
): Promise<Response> {
  const location = answer.status === 302 ? answer.headers.get("location") : null;
  if (location === null) return answer;
  const code = new URL(location, completion.accountOrigin).searchParams.get("code");
  const result = decision === "approve" ? (code === null ? undefined : { code }) : { error: "access_denied" as const };
  if (result === undefined) return answer;
  const redirect = await completeAtAccount(http, completion, result);
  return redirect === undefined ? answer : new Response(null, { status: 302, headers: { location: redirect } });
}
