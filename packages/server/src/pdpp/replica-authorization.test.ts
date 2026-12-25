import { fixedOwnedAccountStorageMode as explicitLegacyStorageMode } from "@opendatalabs/personal-server-ts-core/test-utils";
import { afterEach, expect, it } from "vitest";
import { Hono } from "hono";
import pino from "pino";
import {
  AuthorizationSessionStore,
  openPdppAuthStore,
  PdppTokenService,
  type Grant,
  type PdppAuthStore,
} from "@opendatalabs/personal-server-ts-core/pdpp";
import {
  createMemoryRecordStore,
  createStreamDeclarationRegistry,
} from "@opendatalabs/personal-server-ts-core/storage/pdpp-records";
import { pdppAuthRoutes } from "../routes/pdpp-auth.js";
import { pdppRecordsRoutes } from "../routes/pdpp-records.js";
import {
  createReplicaAuthorizationService,
  type ReplicaGrantConnection,
} from "./replica-authorization.js";

const owner = "owner-a";
const sourceId = "https://source.example/messages";
const stores: PdppAuthStore[] = [];
afterEach(() => {
  for (const store of stores.splice(0)) store.close();
});

function fixture(
  subject = owner,
  resourceOwner = owner,
  options: { locked?: boolean; pairwise?: boolean } = {},
) {
  const store = openPdppAuthStore(":memory:");
  stores.push(store);
  const grant: Grant = {
    version: options.locked ? "0.1.0" : "0.2.0",
    grant_id: "grant-a",
    issued_at: new Date().toISOString(),
    // A locked grant carries the client's pairwise subject.id (AS item 29);
    // the internal subject travels only as introspection subject_id.
    subject: { id: options.locked ? "pws_pairwise-for-app-a" : subject },
    client: { client_id: "app-a" },
    source: { id: sourceId, kind: "connector" },
    source_declaration: { version: "1" },
    purpose_code: "https://pdpp.dev/purpose/personalization",
    access_mode: "continuous",
    ...(!options.locked && {
      requested: {
        streams: [
          { name: "messages", necessity: "required", fields: ["text"] },
        ],
      },
    }),
    streams: [
      options.locked
        ? {
            name: "messages",
            instance_ids: ["issuer-handle"],
            fields: ["text"],
            required_fields: [],
          }
        : {
            name: "messages",
            instance_ids: ["issuer-handle"],
            fields: ["text"],
          },
    ],
  };
  if (options.pairwise)
    store.assignPairwiseInstanceHandles(subject, "app-a", ["issuer-handle"]);
  store.insertGrant({
    grant,
    subjectId: subject,
    reviewDigest: "exact-owner-review",
    ...(options.pairwise && {
      consentEvidence: { instance_handles: "pairwise" },
    }),
  });
  store.insertAuthCode("code", {
    grantId: grant.grant_id,
    clientId: "app-a",
    redirectUri: "https://app.example/cb",
    codeChallenge: null,
    codeChallengeMethod: null,
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  });
  const tokens = new PdppTokenService(store);
  const issued = tokens.redeemAuthorizationCode({
    code: "code",
    clientId: "app-a",
    redirectUri: "https://app.example/cb",
  });
  expect(issued.ok).toBe(true);
  if (!issued.ok) throw new Error("fixture code not redeemed");
  const credential = tokens.issueOwnerToken({
    subjectId: subject,
    sourceId,
  }).access_token;
  const issuer = new Hono().route(
    "/pdpp/v1",
    pdppAuthRoutes({
      logger: pino({ level: "silent" }),
      store,
      tokens,
      sessions: new AuthorizationSessionStore(),
      resolveDeclaration: () => null,
      inventoryFor: () => ({ eligibleFor: () => ["issuer-handle"] }),
      currentSubjectId: () => owner,
    }),
  );
  let connections: ReplicaGrantConnection[] = [
    {
      owner: resourceOwner,
      sourceId,
      connectionId: "logical-a",
      issuerInstanceId: "issuer-handle",
      localInstanceId: "replica-handle",
    },
  ];
  let unavailable = false;
  let responseOverride: (() => Response) | undefined;
  let localTime = Date.now();
  const decisions: { outcome: string; reason: string }[] = [];
  const auth = createReplicaAuthorizationService({
    owner: resourceOwner,
    issuerOrigin: "https://issuer.example",
    credential: async () => credential,
    connections: () => connections,
    now: () => localTime,
    onDecision: (event) => decisions.push(event),
    fetch: (input, init) =>
      unavailable
        ? Promise.reject(new Error("issuer offline"))
        : responseOverride
          ? Promise.resolve(responseOverride())
          : issuer.request(String(input), init),
  });
  const records = createMemoryRecordStore();
  records.ingestBatch(
    [
      {
        instance: "replica-handle",
        stream: "messages",
        key: "one",
        data: {
          id: "one",
          text: resourceOwner === owner ? "approved" : "foreign-approved",
          secret: "hidden",
        },
        emitted_at: "2026-10-01T00:00:00Z",
      },
      {
        instance: "independent",
        stream: "messages",
        key: "one",
        data: { id: "one", text: "C2-SECRET-SENTINEL" },
        emitted_at: "2026-10-01T00:00:00Z",
      },
    ],
    () => "mutable_state",
    () => ["id"],
  );
  const replica = pdppRecordsRoutes({
    accountStorageMode: explicitLegacyStorageMode("unswitched"),
    store: records,
    auth,
    declarations: createStreamDeclarationRegistry([
      {
        name: "messages",
        semantics: "mutable_state",
        primaryKey: ["id"],
        cursorField: "emitted_at",
        requiredFields: ["id"],
        declaredFields: ["id", "text", "secret"],
      },
    ]),
  });
  const read = (accessToken = issued.issued.access_token) =>
    replica.request("/streams/messages/records", {
      headers: { authorization: `Bearer ${accessToken}` },
    });
  return {
    read,
    store,
    auth,
    tokens,
    grant,
    accessToken: issued.issued.access_token,
    credential,
    decisions,
    wire: () => tokens.introspect(issued.issued.access_token),
    setResponse: (value: () => Response) => {
      responseOverride = value;
    },
    setTime: (value: number) => {
      localTime = value;
    },
    setConnections: (value: ReplicaGrantConnection[]) => {
      connections = value;
    },
    setUnavailable: (value: boolean) => {
      unavailable = value;
    },
  };
}

async function expectRefused(
  pending: Promise<Response> | Response,
  status: number,
  code: string,
) {
  const response = await pending;
  expect(response.status).toBe(status);
  const body = await response.json();
  expect(body.error.code).toBe(code);
  expect(body.data).toBeUndefined();
  // copy-assertion-ok: security sentinels must not occur in denied response bytes.
  for (const sentinel of [
    "approved",
    "foreign-approved",
    "hidden",
    "other connection",
    "C2-SECRET-SENTINEL",
  ])
    expect(JSON.stringify(body)).not.toContain(sentinel);
}
async function expectDenied(pending: Promise<Response> | Response) {
  await expectRefused(pending, 401, "authentication_error");
}
async function expectGrantInvalid(pending: Promise<Response> | Response) {
  await expectRefused(pending, 403, "grant_invalid");
}

it("reads only the issuer-approved connection through its explicit local handle, then rejects the revoked token", async () => {
  const { read, auth, tokens, grant, accessToken, decisions } = fixture();
  const response = await read();
  expect(response.status).toBe(200);
  // copy-assertion-ok: exact cache policy protects token-authorized responses.
  expect(response.headers.get("Cache-Control")).toBe("private, no-store");
  const body = await response.json();
  expect(body.data).toHaveLength(1);
  expect(body.data[0].id).toBe("one");
  expect(
    (await auth.resolveToken(accessToken)).grant?.streams[0].instance_ids,
  ).toEqual(["replica-handle"]);
  expect(body.data[0].data).toEqual({ text: "approved" });
  tokens.revokeGrant(grant.grant_id);
  await expectDenied(read());
  expect(decisions.at(-1)).toEqual({
    outcome: "denied",
    reason: "issuer_inactive",
  });
});

it("denies another owner's active token even when its handle matches", async () => {
  const { read, decisions } = fixture("owner-b");
  await expectDenied(read());
  expect(decisions.at(-1)).toEqual({
    outcome: "denied",
    reason: "owner_mismatch",
  });
});

it("denies an approved token routed to a different owner's replica with colliding local identifiers", async () => {
  const { read, decisions } = fixture(owner, "owner-b");
  await expectDenied(read());
  expect(decisions.at(-1)).toEqual({
    outcome: "denied",
    reason: "owner_mismatch",
  });
  const foreignControl = fixture("owner-b", "owner-b");
  expect((await foreignControl.read()).status).toBe(200);
});

it("fails closed during a partition while the issuer revokes a previously working token, then still denies on reconnect", async () => {
  const { read, setUnavailable, tokens, grant } = fixture();
  expect((await read()).status).toBe(200);
  setUnavailable(true);
  tokens.revokeGrant(grant.grant_id);
  const unavailable = await read();
  expect(unavailable.status).toBe(500);
  expect(unavailable.headers.get("Retry-After")).toBe("5");
  expect((await unavailable.json()).error.code).toBe("api_error");
  setUnavailable(false);
  await expectDenied(read());
});

it("denies a token from an unconfigured issuer rather than selecting an authority from token content", async () => {
  const { read, decisions } = fixture();
  expect((await read()).status).toBe(200);
  await expectDenied(read("pdpp_at_rogue-issuer-token"));
  expect(decisions.at(-1)).toEqual({
    outcome: "denied",
    reason: "issuer_inactive",
  });
});

it("never accepts the introspection owner's credential as an application token", async () => {
  const { read, credential, decisions } = fixture();
  expect((await read()).status).toBe(200);
  await expectDenied(read(credential));
  expect(decisions.at(-1)).toEqual({ outcome: "denied", reason: "token_kind" });
});

it.each(["grant_id", "client_id", "subject_id"])(
  "rejects inconsistent %s without discarding its reason",
  async (member) => {
    const f = fixture();
    expect((await f.read()).status).toBe(200);
    f.setResponse(() =>
      Response.json({ ...f.wire(), [member]: "substituted" }),
    );
    await expectDenied(f.read());
    expect(f.decisions.at(-1)).toEqual({
      outcome: "denied",
      reason: member === "subject_id" ? "owner_mismatch" : "grant_mismatch",
    });
  },
);

it("answers 400 unsupported_version for an unsupported grant major", async () => {
  const f = fixture();
  const wire = JSON.parse(JSON.stringify(f.wire()));
  wire.authorization_details[0].grant.version = "1.0.0";
  f.setResponse(() => Response.json(wire));
  const response = await f.read();
  expect(response.status).toBe(400);
  expect((await response.json()).error.code).toBe("unsupported_version");
  expect(f.decisions.at(-1)).toEqual({
    outcome: "denied",
    reason: "unsupported_version",
  });
});

it.each([
  "v01",
  "unknown-stream-restriction",
  "unknown-time-restriction",
  "empty-fields",
  "duplicate-fields",
])(
  "refuses %s instead of reconstructing or widening an issuer context",
  async (kind) => {
    const f = fixture();
    expect((await f.read()).status).toBe(200);
    const wire = JSON.parse(JSON.stringify(f.wire()));
    const grant = wire.authorization_details[0].grant;
    const stream = grant.streams[0];
    if (kind === "v01") grant.version = "0.1.0";
    if (kind === "unknown-stream-restriction")
      stream.extra_restriction = "must not be stripped";
    if (kind === "unknown-time-restriction")
      stream.time_constraint = {
        field: "collected_at",
        future_restriction: "must not be stripped",
      };
    if (kind === "empty-fields") stream.fields = [];
    if (kind === "duplicate-fields") stream.fields = ["text", "text"];
    f.setResponse(() => Response.json(wire));
    const response = await f.read();
    expect(response.status).toBe(403);
    expect((await response.json()).error.code).toBe("grant_invalid");
    expect(f.decisions.at(-1)).toEqual({
      outcome: "denied",
      reason: "grant_invalid",
    });
  },
);

it.each([
  "server-error",
  "expired-credential",
  "non-json",
  "oversized",
  "redirect",
])(
  "reports %s as unavailable rather than issuer-confirmed revocation",
  async (kind) => {
    const f = fixture();
    expect((await f.read()).status).toBe(200);
    // Whitespace preserves the real issuer context while crossing the byte cap.
    // Without the cap this is a valid, authorizing response, not a parse failure.
    const oversized = JSON.stringify(f.wire()) + " ".repeat(1024 * 1024);
    if (kind === "oversized") {
      expect(Buffer.byteLength(oversized)).toBeGreaterThan(1024 * 1024);
      expect(JSON.parse(oversized)).toEqual(f.wire());
    }
    f.setResponse(() => {
      if (kind === "server-error") return new Response("", { status: 503 });
      if (kind === "expired-credential")
        return new Response("", { status: 401 });
      if (kind === "redirect")
        return new Response("", {
          status: 302,
          headers: { location: "https://rogue.example" },
        });
      return new Response(kind === "non-json" ? "not-json" : oversized);
    });
    const response = await f.read();
    expect(response.status).toBe(500);
    expect(response.headers.get("Retry-After")).toBe("5");
    expect((await response.json()).error.code).toBe("api_error");
    expect(f.decisions.at(-1)).toEqual({
      outcome: "unavailable",
      reason: "issuer_unavailable",
    });
  },
);

it("checks token expiry at the exact local boundary without resurrecting an issuer-expired token", async () => {
  const f = fixture();
  const expiry = f.wire().exp! * 1000;
  f.setTime(expiry - 1);
  expect((await f.read()).status).toBe(200);
  f.setTime(expiry);
  await expectDenied(f.read());
  expect(f.decisions.at(-1)).toEqual({ outcome: "denied", reason: "expired" });
  f.tokens.revokeGrant(f.grant.grant_id);
  f.setTime(expiry - 24 * 3600_000);
  await expectDenied(f.read());
  expect(f.decisions.at(-1)).toEqual({
    outcome: "denied",
    reason: "issuer_inactive",
  });
});

it.each([
  "http://remote.example",
  "https://credential@issuer.example",
  "https://issuer.example/path",
  "https://issuer.example?query",
  "https://issuer.example#fragment",
])(
  "rejects unsafe issuer configuration %s before any token is sent",
  (issuerOrigin) => {
    expect(() =>
      createReplicaAuthorizationService({
        owner,
        issuerOrigin,
        credential: async () => "",
        connections: () => [],
      }),
    ).toThrow();
  },
);

it("rejects an empty owner at construction", () => {
  expect(() =>
    createReplicaAuthorizationService({
      owner: "",
      issuerOrigin: "https://issuer.example",
      credential: async () => "",
      connections: () => [],
    }),
  ).toThrow();
});

it.each([
  "missing",
  "wrong-source",
  "wrong-owner",
  "ambiguous-logical",
  "ambiguous-local",
  "independent-collapse",
])(
  "denies %s connection evidence without guessing from the source",
  async (kind) => {
    const { read, setConnections, decisions } = fixture();
    const connection = {
      owner,
      sourceId,
      connectionId: "logical-a",
      issuerInstanceId: "issuer-handle",
      localInstanceId: "replica-handle",
    };
    const variants: Record<string, ReplicaGrantConnection[]> = {
      missing: [],
      "wrong-source": [
        { ...connection, sourceId: "independent-source" },
        { ...connection, issuerInstanceId: "different-issuer-handle" },
      ],
      "wrong-owner": [
        { ...connection, owner: "independent-owner" },
        { ...connection, issuerInstanceId: "different-issuer-handle" },
      ],
      "ambiguous-logical": [
        connection,
        { ...connection, connectionId: "independent-connection" },
      ],
      "ambiguous-local": [
        connection,
        { ...connection, localInstanceId: "second-handle" },
      ],
      "independent-collapse": [
        connection,
        {
          ...connection,
          connectionId: "independent-connection",
          issuerInstanceId: "another-issuer-handle",
        },
      ],
    };
    setConnections(variants[kind]);
    await expectGrantInvalid(read());
    const reasons: Record<string, string> = {
      missing: "mapping_missing",
      "wrong-source": "mapping_missing",
      "wrong-owner": "mapping_missing",
      "ambiguous-logical": "mapping_ambiguous",
      "ambiguous-local": "mapping_invalid",
      "independent-collapse": "mapping_invalid",
    };
    expect(decisions.at(-1)).toEqual({
      outcome: "denied",
      reason: reasons[kind],
    });
  },
);

it("denies a mismatched grant subject even when the context subject is the replica owner", async () => {
  const f = fixture();
  expect((await f.read()).status).toBe(200);
  const wire = structuredClone(f.wire());
  const entry = wire.authorization_details![0];
  if (!("grant" in entry)) throw new Error("fixture must issue a v0.2 grant");
  entry.grant.subject.id = "owner-b";
  expect(wire.subject_id).toBe(owner);
  f.setResponse(() => Response.json(wire));
  await expectDenied(f.read());
  expect(f.decisions.at(-1)).toEqual({
    outcome: "denied",
    reason: "owner_mismatch",
  });
});

it("denies at grant expiry even while the issuer context token expiry remains in the future", async () => {
  const f = fixture();
  expect((await f.read()).status).toBe(200);
  const wire = structuredClone(f.wire());
  const expiry = wire.exp! * 1000 - 1000;
  const entry = wire.authorization_details![0];
  if (!("grant" in entry)) throw new Error("fixture must issue a v0.2 grant");
  entry.grant.expires_at = new Date(expiry).toISOString();
  f.setResponse(() => Response.json(wire));
  f.setTime(expiry - 1);
  expect((await f.read()).status).toBe(200);
  f.setTime(expiry);
  expect(wire.exp! * 1000).toBeGreaterThan(expiry);
  await expectDenied(f.read());
  expect(f.decisions.at(-1)).toEqual({ outcome: "denied", reason: "expired" });
});

it.each([
  ["an empty string", "", "invalid"],
  ["garbage", "not-a-date", "invalid"],
  // Well-formed enough for the schema, but not an instant: this is the case
  // only the shared end check catches (it used to read as a future date).
  ["a date without a time", "2099-01-01", "expired"],
])(
  "refuses a grant whose end is %s, never reading it as no end",
  async (_label, end, how) => {
    const f = fixture();
    expect((await f.read()).status).toBe(200);
    const wire = structuredClone(f.wire());
    const entry = wire.authorization_details![0];
    if (!("grant" in entry)) throw new Error("fixture must issue a v0.2 grant");
    entry.grant.expires_at = end;
    f.setResponse(() => Response.json(wire));
    if (how === "expired") {
      await expectDenied(f.read());
      expect(f.decisions.at(-1)).toEqual({
        outcome: "denied",
        reason: "expired",
      });
    } else {
      await expectGrantInvalid(f.read());
    }
  },
);

it("denies two approved issuer handles mapped to the same logical connection and local handle", async () => {
  const f = fixture();
  expect((await f.read()).status).toBe(200);
  const wire = structuredClone(f.wire());
  const entry = wire.authorization_details![0];
  if (!("grant" in entry)) throw new Error("fixture must issue a v0.2 grant");
  entry.grant.streams[0].instance_ids.push("second-issuer-handle");
  // A conformant issuer binds every handle it lists (spec-core L2002).
  wire.pdpp_instance_bindings!.push({
    source_id: sourceId,
    stream: "messages",
    instance_id: "second-issuer-handle",
    rs_instance: "second-issuer-handle",
  });
  f.setResponse(() => Response.json(wire));
  f.setConnections(
    ["issuer-handle", "second-issuer-handle"].map((issuerInstanceId) => ({
      owner,
      sourceId,
      connectionId: "logical-a",
      issuerInstanceId,
      localInstanceId: "replica-handle",
    })),
  );
  await expectGrantInvalid(f.read());
  expect(f.decisions.at(-1)).toEqual({
    outcome: "denied",
    reason: "mapping_collapsed",
  });
});

it("accepts a locked 0.1.0 grant whose subject.id is the client's pairwise identifier", async () => {
  const f = fixture(owner, owner, { locked: true });
  const wire = f.wire();
  expect(wire.subject_id).toBe(owner);
  const entry = wire.authorization_details![0];
  expect("grant" in entry && entry.grant.subject.id).toBe(
    "pws_pairwise-for-app-a",
  );
  const response = await f.read();
  expect(response.status).toBe(200);
  const body = await response.json();
  expect(body.data[0].data).toEqual({ text: "approved" });
  expect(
    (await f.auth.resolveToken(f.accessToken)).grant?.streams[0].instance_ids,
  ).toEqual(["replica-handle"]);
});

it("still denies a locked grant whose introspection subject is another owner", async () => {
  const f = fixture("owner-b", owner, { locked: true });
  await expectDenied(f.read());
  expect(f.decisions.at(-1)).toEqual({
    outcome: "denied",
    reason: "owner_mismatch",
  });
});

it("refuses a pre-lock 0.1.0 grant shape (no required_fields) as grant_invalid", async () => {
  const f = fixture(owner, owner, { locked: true });
  const wire = structuredClone(f.wire());
  const entry = wire.authorization_details![0];
  if (!("grant" in entry)) throw new Error("fixture must issue a full grant");
  delete (entry.grant.streams[0] as { required_fields?: string[] })
    .required_fields;
  f.setResponse(() => Response.json(wire));
  const response = await f.read();
  expect(response.status).toBe(403);
  expect((await response.json()).error.code).toBe("grant_invalid");
  expect(f.decisions.at(-1)).toEqual({
    outcome: "denied",
    reason: "grant_invalid",
  });
});

it("refuses duplicate required_fields as grant_invalid, not unavailable", async () => {
  const f = fixture(owner, owner, { locked: true });
  expect((await f.read()).status).toBe(200);
  const wire = structuredClone(f.wire());
  const entry = wire.authorization_details![0];
  if (!("grant" in entry)) throw new Error("fixture must issue a full grant");
  entry.grant.streams[0].required_fields = ["text", "text"];
  f.setResponse(() => Response.json(wire));
  const response = await f.read();
  expect(response.status).toBe(403);
  expect((await response.json()).error.code).toBe("grant_invalid");
  expect(f.decisions.at(-1)).toEqual({
    outcome: "denied",
    reason: "grant_invalid",
  });
});

it("serves a pairwise-handle grant through pdpp_instance_bindings and shows the client only its handle", async () => {
  const f = fixture(owner, owner, { locked: true, pairwise: true });
  const handle = f.store.findInstanceHandle(owner, "app-a", "issuer-handle")!;
  expect(handle).toMatch(/^pwi_/);
  const wire = f.wire();
  expect(wire.pdpp_instance_bindings).toEqual([
    {
      source_id: sourceId,
      stream: "messages",
      instance_id: handle,
      rs_instance: "issuer-handle",
    },
  ]);
  const entry = wire.authorization_details![0];
  expect("grant" in entry && entry.grant.streams[0].instance_ids).toEqual([
    handle,
  ]);
  const response = await f.read();
  expect(response.status).toBe(200);
  const body = await response.json();
  expect(body.data[0].instance_id).toBe(handle);
  expect(JSON.stringify(body)).not.toContain("replica-handle");
  expect(JSON.stringify(body)).not.toContain("issuer-handle");
});

it("denies a locked grant whose introspection carries no binding for a handle", async () => {
  const f = fixture(owner, owner, { locked: true, pairwise: true });
  const wire = structuredClone(f.wire());
  delete wire.pdpp_instance_bindings;
  f.setResponse(() => Response.json(wire));
  await expectGrantInvalid(f.read());
  expect(f.decisions.at(-1)).toEqual({
    outcome: "denied",
    reason: "mapping_missing",
  });
});

it("denies conflicting bindings for one handle", async () => {
  const f = fixture(owner, owner, { locked: true, pairwise: true });
  const wire = structuredClone(f.wire());
  wire.pdpp_instance_bindings!.push({
    ...wire.pdpp_instance_bindings![0],
    rs_instance: "independent",
  });
  f.setResponse(() => Response.json(wire));
  await expectGrantInvalid(f.read());
  expect(f.decisions.at(-1)).toEqual({
    outcome: "denied",
    reason: "mapping_ambiguous",
  });
});
