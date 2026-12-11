// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Two record fixtures built from the seed source's ordinary routes:
//
//   - `resourceReferenceFixture.ownerLookup`: a record whose `ref` field points at a record of another stream of the
//     same source, read by two owner tokens that differ only in whether they reach the target.
//   - `operatorHttpFixture.retainedGrant`: a client grant issued under one declaration revision, the same grant read
//     back after the owner publishes a later revision.
//
// Every row goes in through the owner ingest route, every credential comes from the owner token route or the grant
// journey, and every revision goes through the operator declaration route. Nothing here answers for the product: a
// step the product refuses leaves the fixture out and the cases that need it stay Not run.

import type { OperatorHttpFixture, ResourceReferenceFixture } from "@pdpp/conformance-suite";
import { CORE_HTTP_VERSION } from "@pdpp/conformance-suite";
import {
  VANA_SEED_SOURCE_ID,
  VANA_SEED_STREAM,
  VANA_SEED_TARGET_STREAM,
  vanaSeedDeclaration,
} from "./vana-ps-seed-fixtures.ts";
import type { VanaSeedKit } from "./vana-ps-seed-fixtures.ts";

type Fetch = typeof fetch;
type Json = Record<string, unknown>;

const DATA_ACCESS_TYPE = "https://pdpp.dev/data-access";

const object = (value: unknown): Json =>
  typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : {};

/**
 * The referring row is stored first and the filler after it, and the filler's key is the larger one. The product lists a
 * sync read's changes by (instance_id, key) and defaults to descending order (pdpp-record-query.ts:102, memory-store.ts:577),
 * so the filler sorts above the referring row and takes a one-row first page, leaving the referring row on the second.
 */
const REFERRING_ID = "referrer-1";
/** A second visible row of the referring stream, stored after the referring row with the larger key so it takes the first sync page. */
const FILLER_ID = "referrer-2";
const TARGET_ID = "target-1";
/** The target's stored consent-time value: 2026-04-03 in the -05:00 offset, the same instant as 2026-04-04T00:00:00Z. */
export const TARGET_EVENT_AT = "2026-04-03T19:00:00-05:00";

/**
 * Two owner scopes over one stored reference. The first instance holds the target and the referring record; the
 * second holds only a copy of the referring record. An owner token scoped to the first reaches the target, one scoped
 * to the second does not, and both read a referring record whose `ref` field names the target.
 *
 * Owner and client controls use separate handles. Sync is exposed only when the same genuine client grant names
 * the referring and target streams for the witnessed connection. Other client-negative controls remain absent.
 */
export function vanaResourceReferenceFixture(kit: VanaSeedKit): () => Promise<ResourceReferenceFixture | null> {
  return async () => {
    const owner = await kit.sourceOwner();
    const reaching = owner ? await kit.openInstance(owner, "Reference fixture: target in scope") : null;
    const missing = owner ? await kit.openInstance(owner, "Reference fixture: target out of scope") : null;
    if (!(owner && reaching && missing)) {
      return null;
    }
    const ref = { source_id: VANA_SEED_SOURCE_ID, stream: VANA_SEED_TARGET_STREAM, record_id: TARGET_ID };
    const targetRow = { id: TARGET_ID, data: { id: TARGET_ID, label: "Reference target", event_at: TARGET_EVENT_AT } };
    const referring = {
      id: REFERRING_ID,
      data: { id: REFERRING_ID, label: "Referring record", ref },
    };
    const stored =
      (await kit.ingest(owner, reaching.id, [targetRow], VANA_SEED_TARGET_STREAM)) &&
      (await kit.ingest(owner, reaching.id, [referring])) &&
      (await kit.ingest(owner, reaching.id, [{ id: FILLER_ID, data: { id: FILLER_ID, label: "Filler record" } }])) &&
      (await kit.ingest(owner, missing.id, [referring]));
    if (!stored) {
      return null;
    }
    // The ordinary positive control must be able to read the target with the very same grant.
    const client = await kit.issueClient(owner, [reaching], ["id", "ref"], [
      { name: VANA_SEED_TARGET_STREAM, fields: ["id"] },
    ]);
    const handle = client?.handleOf.get(reaching.id);
    if (!(client && handle)) {
      return null;
    }
    const streams = Array.isArray(client.grant.streams) ? client.grant.streams : [];
    const targetGrant = streams.map(object).filter(({ name }) => name === VANA_SEED_TARGET_STREAM);
    const targetHandles = targetGrant.length === 1 ? targetGrant[0]?.instance_ids : undefined;
    // The product's grant translates each stored instance once per client (across its streams).
    // Bind the target to the client handle already witnessed for the fixture connection; never
    // infer a target handle by position or pass an owner-only handle to a client read.
    const witnessedTarget = Array.isArray(targetHandles) &&
      targetHandles.length === 1 && targetHandles[0] === handle;
    return {
      allowed: { grant: kit.issued(client), referringInstanceId: handle },
      ownerLookup: {
        allowed: { accessToken: reaching.scoped, referringInstanceId: reaching.id },
        restricted: { accessToken: missing.scoped, referringInstanceId: missing.id },
        targetInstanceId: reaching.id,
      },
      referring: { stream: VANA_SEED_STREAM, id: REFERRING_ID, field: "ref" },
      restricted: [],
      // Target-only change, both ordinary owner journeys: the owner deletes the target record, then ingests it again
      // through the route the seed used. Nothing else of the referring stream is touched.
      ...(witnessedTarget && {
        sync: {
          deleteTarget: () => kit.remove(reaching.scoped, VANA_SEED_TARGET_STREAM, reaching.id, TARGET_ID),
          restoreTarget: () => kit.ingest(owner, reaching.id, [targetRow], VANA_SEED_TARGET_STREAM),
        },
      }),
      target: {
        sourceId: VANA_SEED_SOURCE_ID,
        stream: VANA_SEED_TARGET_STREAM,
        recordId: TARGET_ID,
        instanceId: witnessedTarget ? handle : reaching.id,
      },
    };
  };
}

export interface RetainedGrantConfig {
  readonly baseUrl: string;
  readonly http?: Fetch;
  /** The operator credential for POST /pdpp/declarations. Without it no later revision can be published. */
  readonly operatorToken?: string | undefined;
}

type Retained = NonNullable<OperatorHttpFixture["retainedGrant"]>;

/**
 * A grant issued under the seed source's current declaration revision, then read after the owner publishes a later
 * revision of that source. `rows` is what the seed wrote, projected to the grant's two fields. The revision adds one
 * optional field to the seed stream and changes nothing the grant froze. The grant is re-resolved through the
 * server's own introspection of the grant's token, the call the resource server makes. Undefined when any step is
 * refused.
 *
 * The result is made once per run and shared: the later revision is published once.
 */
export function vanaRetainedGrantFixture(kit: VanaSeedKit, config: RetainedGrantConfig): () => Promise<Retained | undefined> {
  const http = config.http ?? fetch;
  const base = config.baseUrl.replace(/\/$/u, "");
  let made: Promise<Retained | undefined> | undefined;

  const publish = async (version: string): Promise<boolean> => {
    if (!config.operatorToken) {
      return false;
    }
    const current = vanaSeedDeclaration();
    const streams = (current.streams as Json[]).map((stream) => {
      if (stream.name !== VANA_SEED_STREAM) {
        return stream;
      }
      const schema = object(stream.schema);
      return { ...stream, schema: { ...schema, properties: { ...object(schema.properties), added_later: { type: "string" } } } };
    });
    const response = await http(`${base}/pdpp/declarations`, {
      method: "POST",
      headers: { authorization: `Bearer ${config.operatorToken}`, "content-type": "application/json" },
      body: JSON.stringify({ ...current, declaration_version: version, streams }),
      redirect: "error",
    });
    const answer = response.status === 200 ? object(await response.json().catch(() => undefined)) : {};
    return answer.version === version && typeof answer.digest === "string";
  };

  const make = async (): Promise<Retained | undefined> => {
    const owner = await kit.sourceOwner();
    const instance = owner ? await kit.openInstance(owner, "Retained grant fixture") : null;
    const data = { id: "retained-1", label: "Retained grant row", note: "retained-note-value" };
    if (!(owner && instance && (await kit.ingest(owner, instance.id, [{ id: data.id, data }])))) {
      return undefined;
    }
    const client = await kit.issueClient(owner, [instance], ["id", "note"]);
    const handle = client?.handleOf.get(instance.id);
    if (!(client && handle)) {
      return undefined;
    }
    const version = `seed-retained-${crypto.randomUUID()}`;
    if (!(await publish(version))) {
      return undefined;
    }
    const url = `${base}/v1/streams/${VANA_SEED_STREAM}/records`;
    const response = await http(url, {
      headers: { authorization: `Bearer ${client.accessToken}`, "pdpp-version": CORE_HTTP_VERSION },
    });
    const introspected = await http(`${base}/pdpp/v1/introspect`, {
      method: "POST",
      headers: { authorization: `Bearer ${owner}`, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ token: client.accessToken }).toString(),
    });
    const details = object(await introspected.json().catch(() => undefined)).authorization_details;
    const resolved = (Array.isArray(details) ? details : []).map(object).find(({ type }) => type === DATA_ACCESS_TYPE);
    if (!resolved?.grant) {
      return undefined;
    }
    return {
      currentDeclarationRevision: version,
      issuedGrant: client.grant,
      read: {
        query: {},
        request: { method: "GET", url: `${base}/v1/streams/${VANA_SEED_STREAM}/records`, headerNames: ["authorization", "pdpp-version"] },
        requestedVersion: CORE_HTTP_VERSION,
        response: {
          body: await response.json().catch(() => undefined),
          headers: [...response.headers],
          status: response.status,
        },
      },
      resolvedGrant: resolved.grant,
      rows: [
        {
          object: "record",
          id: data.id,
          instance_id: handle,
          stream: VANA_SEED_STREAM,
          data: { id: data.id, note: data.note },
        },
      ],
    };
  };

  return () => {
    made ??= make().catch(() => undefined);
    return made;
  };
}
