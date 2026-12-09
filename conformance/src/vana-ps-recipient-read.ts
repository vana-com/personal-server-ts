// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// `readAsRecipient` on the separate lifecycle server (RS-2 O6).
//
// The member itself is `vanaLifecycleReads(...).readAsRecipient` (vana-ps-lifecycle-reads.ts): an ordinary read with
// the recipient's access token, then the server's own introspection of that token for the grant and the client. It
// reports what the server answered and decides nothing. What it could not observe on the separate server is a record
// id: that server boots with no records, so a granted read answers 200 with an empty page and the case stops at
// "the first recipient's granted read could not be observed".
//
// This file arranges that state, once, before the first recipient read: it registers no connection of its own, reads
// the instance handle from a real grant review (the only surface that publishes it), and ingests a few rows of the
// declared stream through the owner-authenticated producer route. A refusal at any step leaves the server as it was;
// the read is then made as before and a missing record stays "not run". Nothing here answers for the product.

import type { LifecycleReadMembers } from "./vana-ps-lifecycle-reads.ts";
import { writeQuery } from "./vana-ps-owner.ts";

const ROWS = 3;

type Json = Record<string, unknown>;
const object = (value: unknown): Json =>
  typeof value === "object" && value !== null ? (value as Json) : {};

export interface RecipientSeedSource {
  readonly baseUrl: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly sourceId: string;
  readonly stream: { readonly name: string; readonly fields: readonly string[] };
  readonly purposeCode: string;
  readonly detailType: string;
  readonly codeChallenge: string;
  /** The owner token for the separate server's source, or null when it cannot be minted. */
  readonly ownerToken: () => Promise<string | null>;
}

/** One row per key, shaped as the declared stream's fields allow (id, name, genres, source_updated_at). */
function rowFor(fields: readonly string[], index: number): { key: string; data: Json } {
  const id = `recipient_${index}`;
  const values: Json = {
    id,
    name: `Recipient ${index}`,
    genres: ["indie"],
    source_updated_at: `2026-01-${String(index).padStart(2, "0")}T00:00:00Z`,
  };
  return { key: id, data: Object.fromEntries(fields.filter((f) => f in values).map((f) => [f, values[f]])) };
}

async function seed(source: RecipientSeedSource): Promise<void> {
  const owner = await source.ownerToken();
  if (!owner) return;
  const headers = { authorization: `Bearer ${owner}`, "content-type": "application/json" };
  const opened = await fetch(`${source.baseUrl}/pdpp/v1/authorize`, {
    method: "POST",
    headers,
    body: JSON.stringify({
      client_id: source.clientId,
      redirect_uri: source.redirectUri,
      code_challenge: source.codeChallenge,
      code_challenge_method: "S256",
      client_display: { name: "pdpp-conformance-suite" },
      authorization_details: [
        {
          type: source.detailType,
          source: { id: source.sourceId },
          purpose_code: source.purposeCode,
          access_mode: "continuous",
          streams: [{ name: source.stream.name, fields: [...source.stream.fields] }],
        },
      ],
    }),
  });
  const sessionId = object(await opened.json().catch(() => undefined)).session_id;
  if (!opened.ok || typeof sessionId !== "string") return;
  const reviewed = await fetch(`${source.baseUrl}/pdpp/v1/authorize/${encodeURIComponent(sessionId)}/review`, {
    headers: { authorization: `Bearer ${owner}` },
  });
  const streams = object(object(object(await reviewed.json().catch(() => undefined)).review).data).streams;
  const first = Array.isArray(streams) ? object(streams.find((s) => object(s).name === source.stream.name)) : {};
  const instance = Array.isArray(first.instance_ids) ? first.instance_ids[0] : undefined;
  if (!reviewed.ok || typeof instance !== "string") return;
  const emitted = new Date().toISOString();
  const rows = Array.from({ length: ROWS }, (_, at) => rowFor(source.stream.fields, at + 1)).map(({ key, data }) => ({
    instance,
    key,
    emitted_at: emitted,
    data,
  }));
  await fetch(
    `${source.baseUrl}/v1/streams/${encodeURIComponent(source.stream.name)}/records/ingest?${writeQuery(source.sourceId)}`,
    { method: "POST", headers, body: JSON.stringify(rows) }
  );
}

/** `readAsRecipient` that first arranges, once, records for the recipient to read. A failed arrangement changes nothing. */
export function withRecipientRecords(
  reads: Pick<LifecycleReadMembers, "readAsRecipient">,
  source: RecipientSeedSource
): Pick<LifecycleReadMembers, "readAsRecipient"> {
  let arranged: Promise<void> | undefined;
  return {
    readAsRecipient: async (accessToken, clientId) => {
      arranged ??= seed(source).catch(() => undefined);
      await arranged;
      return await reads.readAsRecipient(accessToken, clientId);
    },
  };
}
