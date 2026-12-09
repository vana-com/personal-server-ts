// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The authorization family's `controls.setSecondInstance`: a second eligible instance on the selection fixture's source.
//
// The server lists one set of connections for a source and treats each as an eligible instance
// (packages/server/src/pdpp/records-bootstrap.ts:543-546, `eligibleFor`). The owner route
// `PUT /pdpp/connections/{id}` registers one, `GET /pdpp/connections` lists them and `DELETE` removes one. This control
// registers a second connection through that route and then reads the list back; it fails with the missing-control stop
// unless the server lists two. It never answers a case in the product's place and adds no hook to the server.
//
// The added connection holds no records: eligibility is the connection, not its content. `restore` deletes the
// connection this control added, so the next case starts from the one connection the fixture seeded.

import type { AuthorizationControls } from "@pdpp/conformance-suite";
import { adapterStep, SELECTION_FIXTURE as FIXTURE, ProductAnswer, stop } from "@pdpp/conformance-suite";
import { connectorOf } from "./vana-ps-owner.ts";

type Json = Record<string, unknown>;

export interface SecondInstanceConfig {
  readonly baseUrl: string;
  readonly http: typeof fetch;
  /** The owner token for one source, minted fresh at each use. */
  readonly ownerBearer: (source: string) => Promise<string>;
  /** Bring back an eligible owner (the fixture's own connection) when none is registered. */
  readonly makeEligible: () => Promise<void>;
}

const object = (value: unknown): Json =>
  typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : {};

export function vanaSecondInstance(config: SecondInstanceConfig) {
  const base = config.baseUrl.replace(/\/$/u, "");
  const source = FIXTURE.source;
  let added: string | undefined;

  const call = async (member: string, method: string, path: string, shown: string, body?: Json): Promise<Json> => {
    const owner = await config.ownerBearer(source);
    const request = { method, url: `${base}${shown}` };
    const response = await adapterStep(
      member,
      () =>
        config.http(`${base}${path}`, {
          method,
          headers: { authorization: `Bearer ${owner}`, ...(body ? { "content-type": "application/json" } : {}) },
          ...(body ? { body: JSON.stringify(body) } : {}),
        }),
      { request }
    );
    const answer = object(await response.json().catch(() => undefined));
    if (!response.ok) {
      throw new ProductAnswer(member, { status: response.status, body: answer, request });
    }
    return answer;
  };

  const listed = async (): Promise<string[]> => {
    const answer = await call(
      "secondInstance.list",
      "GET",
      `/pdpp/connections?source_id=${encodeURIComponent(source)}`,
      "/pdpp/connections"
    );
    const rows = Array.isArray(answer.connections) ? answer.connections : [];
    return rows.flatMap((row) => {
      const id = object(row).connection_id;
      return typeof id === "string" ? [id] : [];
    });
  };

  const setSecondInstance: NonNullable<AuthorizationControls["setSecondInstance"]> = async () => {
    if ((await listed()).length === 0) {
      await config.makeEligible();
    }
    if ((await listed()).length < 2) {
      const id = `conn_${crypto.randomUUID()}`;
      await call("secondInstance.register", "PUT", `/pdpp/connections/${id}`, "/pdpp/connections/{connection}", {
        source_id: source,
        method_id: connectorOf(source),
        label: "",
      });
      added = id;
    }
    // Observed independently of the registration answer: the owner's own list must show two eligible instances.
    if ((await listed()).length < 2) {
      throw stop.control(
        "controls.setSecondInstance",
        "Two connections of the fixture source listed by the owner route after registering a second one"
      );
    }
  };

  return {
    controls: { setSecondInstance },
    /** Delete the connection this control added; nothing is called when it added none. */
    restore: async () => {
      if (added === undefined) return;
      const id = added;
      added = undefined;
      const remaining = await listed();
      if (remaining.includes(id)) {
        await call("secondInstance.delete", "DELETE", `/pdpp/connections/${encodeURIComponent(id)}`, "/pdpp/connections/{connection}");
      }
    },
  } as const;
}
