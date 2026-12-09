// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The introspection facet for the resources family (lane b6). A cooperating authorization server would change what its
// introspection answers for one bearer. This server has no such control, but it does have the ordinary way a bearer
// becomes inactive: the client's own RFC 7009 revocation (POST /pdpp/v1/token/revoke). After it, the server's
// introspection answers `active: false` for the same grant, and the resource server refuses the next read with 401.
// So `answer(token, "inactive")` is that revocation and nothing else. Every other change names an answer the server
// cannot be made to give through its routes, so it is Not verified (`stop.control`), never answered in its place.
//
// `advance` is a no-op by the server's own design: it keeps no positive introspection cache
// (packages/server/src/pdpp/replica-authorization.ts:175), so there is no cached lifetime to age. `calls` and `requests`
// are not supplied: the resource server's lookups of the introspection route are not observable through its routes.

import type { PdppResponse, ResourceIntrospectionFacet } from "@pdpp/conformance-suite";
import { pdppRequest, stop } from "@pdpp/conformance-suite";

const FORM = { "content-type": "application/x-www-form-urlencoded" } as const;

export function vanaResourceIntrospection(
  base: string,
  clientId: string,
  http: typeof fetch
): ResourceIntrospectionFacet {
  return {
    advance: () => undefined,
    answer: async (token, change) => {
      if (change !== "inactive") {
        throw stop.control(
          `resources.introspection.answer.${change}`,
          "A cooperating authorization server control for an introspection answer this server gives only for a token it holds"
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
