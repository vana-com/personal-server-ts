// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The disposable producer fixture the record cases write to and read back (`recordOperatorFixture`).
//
// Each call opens a fresh, empty instance of one stream: the owner registers a new connection of an operator source
// through the owner connection route, so the instance holds nothing a case did not write, and the owner reads it with
// an owner token scoped to that one instance. Writes go through the owner ingest route, the product's ordinary
// producer path. The source declares one stream per write semantics, each with the shape the contract names: a
// required string `id` (the key), a date-time sort field `event_at`, another required string `label`, and an
// optional `metadata` object of strings and numbers.

import { adapterStep, ProductAnswer } from "@pdpp/conformance-suite";
import type {
  Evidence,
  FixtureRecordWrite,
  FixtureSemantics,
  RecordOperatorFixture,
  ResourcesFamily,
} from "@pdpp/conformance-suite";
import { connectorOf, mintOwnerToken } from "./vana-ps-owner.ts";

type Fetch = typeof fetch;
type Json = Record<string, unknown>;

const SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema";

export const VANA_OPERATOR_SOURCE_ID = "https://pdpp-conformance.invalid/source/operator";
export const VANA_OPERATOR_CONNECTOR = connectorOf(VANA_OPERATOR_SOURCE_ID);
/** One declared stream per write semantics. */
export const VANA_OPERATOR_STREAMS: Readonly<Record<FixtureSemantics, string>> = {
  append_only: "operator_append",
  mutable_state: "operator_mutable",
};

/** The Core SourceDeclaration of the operator source. The boot script writes it beside the others. */
export function vanaOperatorDeclaration(): Json {
  return {
    protocol_version: "0.1.0",
    source: { kind: "connector", id: VANA_OPERATOR_SOURCE_ID },
    declaration_version: "operator-v1",
    publisher: { id: "https://pdpp.dev/conformance-suite" },
    display: { name: "Conformance operator fixture" },
    streams: Object.entries(VANA_OPERATOR_STREAMS).map(([semantics, name]) => ({
      name,
      description: name,
      display: { label: name },
      semantics,
      schema: {
        $schema: SCHEMA_DIALECT,
        type: "object",
        properties: {
          id: { type: "string" },
          event_at: { type: "string", format: "date-time" },
          label: { type: "string" },
          metadata: { type: "object", additionalProperties: { type: ["string", "number"] } },
        },
        required: ["id", "label"],
        additionalProperties: false,
      },
      primary_key: ["id"],
      cursor_field: "event_at",
      consent_time_field: "event_at",
      selection: { fields: true, resources: false },
    })),
    extensions: {},
  };
}

/** The scope rows the server needs to serve the operator source: one per stream, `<connector>.<stream>`. */
export function vanaOperatorScopes(): string[] {
  return Object.values(VANA_OPERATOR_STREAMS).map((name) => `${VANA_OPERATOR_CONNECTOR}.${name}`);
}

export interface VanaOperatorConfig {
  readonly baseUrl: string;
  readonly ownerBootstrapToken: string;
}

/** A connection id of the shape the server takes from the owner: `conn_` and a version 4 UUID. */
const connectionId = (): string => `conn_${crypto.randomUUID()}`;

/** The producer's decision, in the write profile's words: an unchanged re-delivery is a duplicate, a flagged one a conflict. */
function decisionOf(result: Json | undefined): "accepted" | "duplicate" | "conflict" | "rejected" {
  switch (result?.outcome) {
    case "accepted":
      return "accepted";
    case "unchanged":
      return result.flag === "append_only_conflict" ? "conflict" : "duplicate";
    default:
      return "rejected";
  }
}

/** A fresh disposable instance of one operator stream, with the producer's and the owner's tokens for it. */
interface OperatorInstance {
  readonly base: string;
  readonly instance: string;
  readonly stream: string;
  readonly sourceOwner: string;
  readonly ownerToken: string;
}

/** The owner ingest route URL for one operator stream: the product's ordinary producer path. */
const ingestUrl = (base: string, stream: string) =>
  `${base}/v1/streams/${encodeURIComponent(stream)}/records/ingest?${new URLSearchParams({
    method: VANA_OPERATOR_CONNECTOR,
    binding_generation: "1",
  })}`;

/** Send one RECORD envelope through the owner ingest route of the instance. */
const ingest = (opened: OperatorInstance, envelope: Json, http: Fetch) =>
  http(ingestUrl(opened.base, opened.stream), {
    method: "POST",
    headers: { authorization: `Bearer ${opened.sourceOwner}`, "content-type": "application/json" },
    body: JSON.stringify([envelope]),
  });

/** Open a fresh disposable instance of the stream the semantics name. */
export function vanaRecordOperatorFixture(config: VanaOperatorConfig, http: Fetch = fetch) {
  const open = openOperatorInstance(config, http);
  return async (semantics: FixtureSemantics): Promise<RecordOperatorFixture | null> => {
    const opened = await open(semantics);
    if (!opened) {
      return null;
    }
    const { instance, ownerToken, stream } = opened;
    const write = async (record: FixtureRecordWrite): Promise<"accepted" | "duplicate" | "conflict" | "rejected"> => {
      const envelope: Json = {
        instance,
        key: record.key,
        emitted_at: record.emitted_at,
        // A delete carries its key fields in `data`, as Core's RECORD envelope requires; the producer sends what the suite gives.
        ...(record.op === "delete" ? { op: "delete" } : {}),
        data: record.data,
      };
      const response = await ingest({ ...opened, stream: record.stream }, envelope, http);
      const body = (await response.json().catch(() => undefined)) as { results?: Json[] } | undefined;
      return response.ok ? decisionOf(body?.results?.[0]) : "rejected";
    };
    return { instanceId: instance, ownerToken, stream, write };
  };
}

/** Register a fresh instance of the operator source through the owner connection route and scope an owner token to it. */
function openOperatorInstance(config: VanaOperatorConfig, http: Fetch) {
  const base = config.baseUrl.replace(/\/$/u, "");
  return async (semantics: FixtureSemantics): Promise<OperatorInstance | null> => {
    const stream = VANA_OPERATOR_STREAMS[semantics];
    const sourceOwner = await mintOwnerToken(base, config.ownerBootstrapToken, VANA_OPERATOR_SOURCE_ID, http);
    if (!sourceOwner) {
      return null;
    }
    const instance = connectionId();
    const registered = `${base}/pdpp/connections/${instance}`;
    await adapterStep(
      "recordOperatorFixture.register",
      async () => {
        const response = await http(registered, {
          method: "PUT",
          headers: { authorization: `Bearer ${sourceOwner}`, "content-type": "application/json" },
          body: JSON.stringify({
            source_id: VANA_OPERATOR_SOURCE_ID,
            method_id: VANA_OPERATOR_CONNECTOR,
            label: `Disposable ${semantics} instance`,
          }),
        });
        if (!response.ok) {
          throw new ProductAnswer("recordOperatorFixture.register", {
            status: response.status,
            request: { method: "PUT", url: `${base}/pdpp/connections/{id}` },
          });
        }
        return response;
      },
      { request: { method: "PUT", url: `${base}/pdpp/connections/{id}` } }
    );
    // The owner reads this one instance only: its token is scoped to it.
    const scoped = await http(`${base}/pdpp/v1/owner/token`, {
      method: "POST",
      headers: { authorization: `Bearer ${config.ownerBootstrapToken}`, "content-type": "application/json" },
      body: JSON.stringify({ source_id: VANA_OPERATOR_SOURCE_ID, instance_id: instance }),
    });
    const ownerToken = ((await scoped.json().catch(() => undefined)) as { access_token?: unknown } | undefined)
      ?.access_token;
    if (typeof ownerToken !== "string") {
      return null;
    }
    return { base, instance, stream, sourceOwner, ownerToken };
  };
}

/**
 * The exchange as evidence: the credential is never kept, the report's body is cut at 4 KiB, and the wire keeps the body
 * as sent and up to 8 KiB of the answer, for the suite to decode.
 */
async function exchangeEvidence(method: string, url: string, response: Response, sent?: string): Promise<Evidence> {
  const body = await response.clone().text().catch(() => "");
  const headers = { authorization: "Bearer [redacted]", ...(sent === undefined ? {} : { "content-type": "application/json" }) };
  const responseHeaders = Object.fromEntries(response.headers);
  const { pathname, search } = new URL(url);
  return {
    request: { method, url, headers },
    response: { status: response.status, headers: responseHeaders, body: body.slice(0, 4096) },
    wire: {
      request: { ...(sent === undefined ? {} : { body: sent }), headers, target: `${pathname}${search}` },
      response: { body: body.slice(0, 8192), headers: responseHeaders },
    },
  };
}

/**
 * Core 274 at the product's ordinary producer path (the owner ingest route): a fresh append-only instance takes one
 * record, then a valid same-key record with different data. The producer's own answer to the second write is the
 * 4.2-2a evidence: a conflict is reported only when that answer marks the entry `append_only_conflict`.
 * For 4.2-2b the owner reads every route that could show the conflict, once before the differing write and once after:
 * the record, the stream's record list, the stream's changes from the beginning, and the owner lifecycle history. The
 * conflict is visible when a read answers 200 and carries the product's own conflict flag (`append_only_conflict`) or
 * the differing write's unique label; the key and the first write carry neither, so the read before must show none.
 * Every capture goes to the suite with the fixture, which decodes both verdicts itself.
 */
export function vanaAppendOnlyConflict(
  config: VanaOperatorConfig,
  http: Fetch = fetch
): NonNullable<ResourcesFamily["observeAppendOnlyConflict"]> {
  const open = openOperatorInstance(config, http);
  return async () => {
    const opened = await open("append_only");
    if (!opened) {
      return null;
    }
    const key = `k-${crypto.randomUUID()}`;
    const data = (label: string): Json => ({ id: key, label, event_at: "2026-01-01T00:00:00Z" });
    const envelope = (label: string, emittedAt: string): Json => ({
      instance: opened.instance,
      key,
      emitted_at: emittedAt,
      data: data(label),
    });
    const first = await ingest(opened, envelope("original", "2026-01-01T00:00:00Z"), http);
    const firstBody = (await first.clone().json().catch(() => undefined)) as { results?: Json[] } | undefined;
    if (!first.ok || decisionOf(firstBody?.results?.[0]) !== "accepted") {
      return null;
    }
    const differing = `different-${crypto.randomUUID()}`;
    const ownerReads = async () => {
      const read = async (url: string, token: string) => {
        const response = await http(url, { headers: { authorization: `Bearer ${token}` } });
        return { url, response, body: await response.clone().text().catch(() => "") };
      };
      const stream = `${opened.base}/v1/streams/${encodeURIComponent(opened.stream)}`;
      const reads = [
        await read(`${stream}/records/${encodeURIComponent(key)}`, opened.ownerToken),
        await read(`${stream}/records`, opened.ownerToken),
        await read(`${stream}/records?${new URLSearchParams({ changes_since: "beginning" })}`, opened.ownerToken),
        await read(`${opened.base}/pdpp/v1/owner/lifecycle/history`, config.ownerBootstrapToken),
      ];
      const showing = reads.find(
        ({ response, body }) =>
          response.status === 200 && (body.includes("append_only_conflict") || body.includes(differing))
      );
      // The evidence is the read that showed the conflict, or the record read when none did.
      const cited = showing ?? reads[0]!;
      return {
        shown: showing !== undefined,
        record: await exchangeEvidence("GET", cited.url, cited.response),
        all: await Promise.all(reads.map(({ url, response }) => exchangeEvidence("GET", url, response))),
      };
    };
    const answered = (one: Evidence | undefined, other: Evidence | undefined) =>
      one?.response.status === 200 && other?.response.status === 200;
    const before = await ownerReads();
    const sent = envelope(differing, "2026-01-02T00:00:00Z");
    const second = await ingest(opened, sent, http);
    const secondBody = (await second.clone().json().catch(() => undefined)) as { results?: Json[] } | undefined;
    const producer = await exchangeEvidence("POST", ingestUrl(opened.base, opened.stream), second, JSON.stringify([sent]));
    const after = await ownerReads();
    return {
      producerReportedConflict: second.ok && decisionOf(secondBody?.results?.[0]) === "conflict",
      ownerBefore: before.shown,
      ownerAfter: after.shown,
      exchanges: {
        producer,
        ownerBefore: before.record,
        ownerAfter: after.record,
        // Only the routes that answered the owner both times: a route that refuses the owner shows the owner nothing.
        ownerReadsBefore: before.all.filter((read, index) => answered(read, after.all[index])),
        ownerReadsAfter: after.all.filter((read, index) => answered(before.all[index], read)),
      },
      fixture: { instanceId: opened.instance, key, first: data("original"), differing: data(differing) },
      conflictMarks: ["append_only_conflict"],
    };
  };
}
