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

  /** Delete the connection this control added and keep it recorded until the ordinary list no longer shows it. */
  const restore = async (): Promise<void> => {
    if (added === undefined) return;
    const id = added;
    if ((await listed()).includes(id)) {
      await call("secondInstance.delete", "DELETE", `/pdpp/connections/${encodeURIComponent(id)}`, "/pdpp/connections/{connection}");
      if ((await listed()).includes(id)) {
        throw stop.fixture(
          "second-instance",
          "The connection this control added is still listed by the owner route after its deletion; it stays recorded"
        );
      }
    }
    added = undefined;
  };

  const setSecondInstance: NonNullable<AuthorizationControls["setSecondInstance"]> = async () => {
    // A connection left by an earlier arrangement must be confirmed gone first; otherwise the state is dirty.
    if (added !== undefined) {
      await restore().catch((error: unknown) => {
        throw stop.fixture("second-instance", "A connection added by an earlier arrangement is not confirmed removed", error);
      });
    }
    if (new Set(await listed()).size === 0) {
      await config.makeEligible();
    }
    if (new Set(await listed()).size < 2) {
      const id = `conn_${crypto.randomUUID()}`;
      // Recorded before the request: an answer lost in flight must not leave an unknown connection behind.
      added = id;
      await call("secondInstance.register", "PUT", `/pdpp/connections/${id}`, "/pdpp/connections/{connection}", {
        source_id: source,
        method_id: connectorOf(source),
        label: "",
      });
    }
    // Observed independently of the registration answer: the owner's own list must show two distinct identities,
    // and the one this control created must be among them.
    const identities = new Set(await listed());
    if (identities.size < 2 || (added !== undefined && !identities.has(added))) {
      throw stop.control(
        "controls.setSecondInstance",
        "Two distinct connections of the fixture source, including the one just registered, listed by the owner route"
      );
    }
  };

  return {
    controls: { setSecondInstance },
    /** Delete the connection this control added; nothing is called when it added none. */
    restore,
  } as const;
}
