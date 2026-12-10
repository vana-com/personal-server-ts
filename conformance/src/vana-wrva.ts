// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Inputs the resources cases need that only the disposable server can give. Each is read from the server's own owner
// routes (an owner token narrowed to one connection, the owner's connection route); nothing here answers for the product.

import { requireOwnerToken } from "./vana-ps-owner.ts";

type Fetch = typeof fetch;

/** A view the disposable server's declaration gains in the arrangement: the same fields as the titles view, another name. */
export const WRVA_EQUIVALENT_VIEW = "titles_alias";

/** What a resources family on the disposable server offers beyond the measured one. */
export interface DisposableResources {
  /** The server's other source (the Spotify source the launcher seeds) and one record of it, for the cross-source reference case. */
  readonly foreign: { readonly sourceId: string; readonly instance: string; readonly stream: string; readonly recordId: string };
}

/** Why the owner-query legs the product cannot offer do not apply to its owner surface (Core 2228: each is a MAY for an owner read). */
export const WRVA_OWNER_QUERY_STATEMENTS: Readonly<Record<string, string>> = {
  "ownerQuery.expansion":
    "the product declares no expandable relation: its owner stream metadata reports no relationships (packages/core/src/pdpp-http/pdpp-records.ts:1318-1340), and owner expansion is optional (Core 2228).",
  "ownerQuery.filter":
    "the product's owner list takes no filter the target can offer on the notes streams, and owner filters are optional (Core 2228).",
  "ownerQuery.subject":
    "this deployment binds one owner to the server, so no second subject exists to vary (vana-ps-adapter.ts foreignSubjectOwnerToken).",
};

/** An owner token for `sourceId` limited to one connection (POST /pdpp/v1/owner/token with instance_id). */
export async function mintNarrowOwner(
  base: string,
  bootstrapToken: string,
  sourceId: string,
  instance: string,
  http: Fetch
): Promise<string> {
  const url = `${base}/pdpp/v1/owner/token`;
  const response = await http(url, {
    method: "POST",
    headers: { authorization: `Bearer ${bootstrapToken}`, "content-type": "application/json" },
    body: JSON.stringify({ source_id: sourceId, instance_id: instance }),
  });
  const body = (await response.json().catch(() => undefined)) as { access_token?: unknown } | undefined;
  if (typeof body?.access_token !== "string") {
    throw new Error(`The product answered ${response.status} to a connection-scoped owner token request`);
  }
  return body.access_token;
}

export { requireOwnerToken };
