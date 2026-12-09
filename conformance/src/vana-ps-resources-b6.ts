// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The introspection facet for the resources family (lane b6). A cooperating authorization server would change what its
// introspection answers for one bearer. This server has no such control, but it does have the ordinary way a bearer
// becomes inactive: the client's own RFC 7009 revocation (POST /pdpp/v1/token/revoke). That route also answers 200
// for a token it did not revoke (unknown, or another client's), so its status proves nothing. `answer(token,
// "inactive")` therefore revokes and then reads the server's own introspection route (POST /pdpp/v1/introspect, owner
// bearer) and reports inactivity only when that answer is 200 with `active: false`. With no owner bearer, or an
// introspection answer that is not a decodable active/inactive result, nothing is revoked or the case is Not verified
// (`stop.control`); the kit never reports inactivity it did not observe.
//
// What a pass then shows: the co-located resource server, which reads live token state on every call (the
// `resolveToken` path in packages/core/src/ports/pdpp-auth.ts:171, used by packages/server/src/api-auth.ts:169),
// refuses a revoked bearer. It does not show how a separated resource server handles an `active: false` answer from
// a separate authorization server: that introspection is owner-token only, so the kit does not claim it.
//
// `advance(seconds)` waits that long in real time (at most REAL_WAIT_LIMIT_SECONDS); a longer advance stops. The
// product's clock is never set or moved.
// `calls` and `requests` are not supplied: the resource server's lookups of the introspection route are not
// observable through its routes. Revoking ends the token's grant, so a case that calls `inactive` must treat it as
// its last step with that bearer.

import type { PdppResponse, ResourceIntrospectionFacet } from "@pdpp/conformance-suite";
import { pdppRequest, stop } from "@pdpp/conformance-suite";

const FORM = { "content-type": "application/x-www-form-urlencoded" } as const;

/** The longest advance the kit waits out in real time. */
export const REAL_WAIT_LIMIT_SECONDS = 120;

export function vanaResourceIntrospection(
  base: string,
  clientId: string,
  http: typeof fetch,
  /** An owner bearer for the introspection route, or undefined when the server gave none. */
  ownerBearer: () => Promise<string | undefined>
): ResourceIntrospectionFacet {
  const introspect = (token: string, owner: string): Promise<PdppResponse> =>
    pdppRequest(base, "/pdpp/v1/introspect", {
      method: "POST",
      token: owner,
      headers: FORM,
      body: new URLSearchParams({ token }).toString(),
      fetch: http,
    });
  const activeOf = (reply: PdppResponse): boolean | undefined => {
    const body = reply.json;
    const active = reply.status === 200 && typeof body === "object" && body !== null
      ? (body as Record<string, unknown>).active
      : undefined;
    return typeof active === "boolean" ? active : undefined;
  };
  return {
    // The kit never moves the product's clock. It lets the time pass instead: a short advance waits that many
    // seconds of real time, so the resource server's own clock has moved at least that far when it returns.
    advance: async (seconds) => {
      if (!(Number.isFinite(seconds) && seconds >= 0 && seconds <= REAL_WAIT_LIMIT_SECONDS)) {
        throw stop.control(
          "resources.introspection.advance",
          `A real-time wait of ${seconds} seconds; the kit waits at most ${REAL_WAIT_LIMIT_SECONDS} seconds and never moves the product's clock`,
        );
      }
      await new Promise((resolve) => setTimeout(resolve, Math.ceil(seconds * 1000)));
    },
    answer: async (token, change) => {
      if (change !== "inactive") {
        throw stop.control(
          `resources.introspection.answer.${change}`,
          "A cooperating authorization server control for an introspection answer this server gives only for a token it holds"
        );
      }
      // Before anything irreversible: the product's introspection must be reachable and must decode.
      const owner = await ownerBearer();
      // The bearer must be active before revocation, or a no-op revoke would look like a revocation.
      if (owner === undefined || activeOf(await introspect(token, owner)) !== true) {
        throw stop.control(
          "resources.introspection.answer.inactive",
          "An owner bearer the server's introspection route accepts, and a token it reports active, to observe the answer after revocation"
        );
      }
      const reply: PdppResponse = await pdppRequest(base, "/pdpp/v1/token/revoke", {
        method: "POST",
        headers: FORM,
        body: new URLSearchParams({ token, token_type_hint: "access_token", client_id: clientId }).toString(),
        fetch: http,
      });
      if (reply.status !== 200) {
        throw stop.control(
          "resources.introspection.answer.inactive",
          `The server's token revocation answered HTTP ${reply.status}, so the grant was not made inactive`
        );
      }
      // A 200 from revocation is not proof (it answers 200 for a token it did not revoke): observe the server.
      if (activeOf(await introspect(token, owner)) !== false) {
        throw stop.control(
          "resources.introspection.answer.inactive",
          "Revocation that makes the server's own introspection answer active:false for this token"
        );
      }
    },
    calls: () => {
      throw stop.control(
        "resources.introspection.calls",
        "The resource server's lookups of the introspection route, which its routes do not expose"
      );
    },
    requests: () => {
      throw stop.control(
        "resources.introspection.requests",
        "The protected requests the resource server served, which its routes do not expose"
      );
    },
  };
}
