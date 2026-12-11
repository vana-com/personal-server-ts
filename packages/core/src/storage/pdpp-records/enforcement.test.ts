import { describe, it, expect } from "vitest";
import {
  resolveReadScope,
  recordWithinGrantTimeConstraint,
  recordKeyWithinGrantResources,
  mapInactiveToError,
} from "./enforcement.js";
import { PdppError } from "../../errors/pdpp-catalog.js";
import type { PdppTokenContext, Grant } from "../../ports/pdpp-auth.js";
import type { StreamDeclaration } from "./stream-declaration.js";

const messagesDecl: StreamDeclaration = {
  name: "messages",
  semantics: "append_only",
  primaryKey: ["id"],
  cursorField: "source_created_at",
  requiredFields: ["id"],
};

function clientGrant(overrides: Partial<Grant["streams"][number]> = {}): Grant {
  return {
    version: "0.1.0",
    grant_id: "grant_1",
    issued_at: "2026-01-01T00:00:00Z",
    subject: { id: "sub_1" },
    client: { client_id: "client_1" },
    source: { kind: "provider_native", id: "src_1" },
    source_declaration: { version: "1" },
    purpose_code: "test",
    access_mode: "continuous",
    streams: [
      {
        name: "messages",
        instance_ids: ["inst_1"],
        fields: ["id", "content"],
        ...overrides,
      },
    ],
  };
}

describe("resolveReadScope", () => {
  it("gives an owner token an unrestricted field projection", () => {
    const context: PdppTokenContext = {
      active: true,
      tokenKind: "owner",
      subjectId: "sub_1",
    };
    const scope = resolveReadScope(context, "messages", messagesDecl);
    expect(scope.fields).toBeUndefined();
  });

  it("keeps schema-required fields in a sparse owner read", () => {
    const context: PdppTokenContext = {
      active: true,
      tokenKind: "owner",
      subjectId: "sub_1",
    };
    const declaration: StreamDeclaration = {
      ...messagesDecl,
      declaredFields: ["id", "content", "extra"],
    };
    const scope = resolveReadScope(context, "messages", declaration, [
      "content",
    ]);
    expect(scope.fields).toEqual(["content", "id"]);
    expect(scope.schemaRequiredFloor).toBe(true);
  });

  it("floors a sparse owner read even without a declared field list", () => {
    const context: PdppTokenContext = {
      active: true,
      tokenKind: "owner",
      subjectId: "sub_1",
    };
    const scope = resolveReadScope(context, "messages", messagesDecl, [
      "content",
    ]);
    expect(scope.fields).toEqual(["content", "id"]);
    expect(scope.schemaRequiredFloor).toBe(true);
  });

  it("gives an owner read with no requested fields every declared field", () => {
    const context: PdppTokenContext = {
      active: true,
      tokenKind: "owner",
      subjectId: "sub_1",
    };
    const declaration: StreamDeclaration = {
      ...messagesDecl,
      declaredFields: ["id", "content", "extra"],
    };
    const scope = resolveReadScope(context, "messages", declaration);
    expect(scope.fields).toEqual(["id", "content", "extra"]);
    expect(scope.schemaRequiredFloor).toBe(true);
  });

  it("rejects an owner read naming a field the declaration does not declare", () => {
    const context: PdppTokenContext = {
      active: true,
      tokenKind: "owner",
      subjectId: "sub_1",
    };
    const declaration: StreamDeclaration = {
      ...messagesDecl,
      declaredFields: ["id", "content"],
    };
    try {
      resolveReadScope(context, "messages", declaration, ["nope"]);
      expect.unreachable();
    } catch (err) {
      expect((err as PdppError).code).toBe("unknown_field");
      expect((err as PdppError).status).toBe(400);
    }
  });

  it("scopes a client token to the matching StreamGrant's fields and instance_ids", () => {
    const context: PdppTokenContext = {
      active: true,
      tokenKind: "client",
      subjectId: "sub_1",
      grant: clientGrant(),
    };
    const scope = resolveReadScope(context, "messages", messagesDecl);
    expect(scope.instanceIds).toEqual(["inst_1"]);
    expect(scope.fields).toEqual(expect.arrayContaining(["id", "content"]));
  });

  it("refuses mixed fields with the same permission answer before reading either declaration", () => {
    const context: PdppTokenContext = {
      active: true,
      tokenKind: "client",
      subjectId: "sub_1",
      grant: clientGrant({ fields: ["id"] }),
    };
    const askedFor = ["id", "outside"];
    let declarationReads = 0;
    for (const declaration of [messagesDecl, undefined]) {
      const lookup = () => {
        declarationReads++;
        return declaration;
      };
      try {
        resolveReadScope(context, "messages", lookup, askedFor);
        expect.unreachable("mixed fields unexpectedly authorized");
      } catch (error) {
        expect(error).toMatchObject({
          status: 403,
          code: "field_not_granted",
          message: "Fields not granted for stream 'messages': outside",
        });
      }
    }
    expect(declarationReads).toBe(0);
  });

  it("maps the inactive legacy-shape result to the stable authorization refusal", () => {
    expect(
      mapInactiveToError({
        active: false,
        inactiveReason: "unsupported_legacy_shape",
      }),
    ).toMatchObject({
      status: 401,
      code: "authorization_state.unsupported_legacy_shape",
    });
  });

  it("never adds schema-required fields absent from the frozen grant", () => {
    const context: PdppTokenContext = {
      active: true,
      tokenKind: "client",
      subjectId: "sub_1",
      grant: clientGrant({ fields: ["content"] }), // omits required "id"
    };
    const scope = resolveReadScope(context, "messages", messagesDecl);
    expect(scope.fields).toEqual(["content"]);
  });

  it("rejects a client token whose grant does not include the requested stream", () => {
    const context: PdppTokenContext = {
      active: true,
      tokenKind: "client",
      subjectId: "sub_1",
      grant: { ...clientGrant(), streams: [] },
    };
    expect(() => resolveReadScope(context, "messages", messagesDecl)).toThrow(
      PdppError,
    );
    try {
      resolveReadScope(context, "messages", messagesDecl);
    } catch (err) {
      expect((err as PdppError).code).toBe("grant_stream_not_allowed");
      expect((err as PdppError).status).toBe(403);
    }
  });

  it("fails closed on a malformed grant with empty fields", () => {
    const context: PdppTokenContext = {
      active: true,
      tokenKind: "client",
      subjectId: "sub_1",
      grant: clientGrant({ fields: [] }),
    };
    expect(() => resolveReadScope(context, "messages", messagesDecl)).toThrow(
      PdppError,
    );
  });

  it("fails closed on duplicate required_fields in the frozen floor", () => {
    const context: PdppTokenContext = {
      active: true,
      tokenKind: "client",
      subjectId: "sub_1",
      grant: clientGrant({ required_fields: ["id", "id"] }),
    };
    try {
      resolveReadScope(context, "messages", messagesDecl);
      expect.unreachable();
    } catch (err) {
      expect((err as PdppError).code).toBe("grant_invalid");
      expect((err as PdppError).status).toBe(403);
    }
  });

  it("rejects a client token with no resolved grant at all", () => {
    const context: PdppTokenContext = {
      active: true,
      tokenKind: "client",
      subjectId: "sub_1",
    };
    try {
      resolveReadScope(context, "messages", messagesDecl);
      expect.unreachable();
    } catch (err) {
      expect((err as PdppError).code).toBe("grant_invalid");
    }
  });

  it("returns not_found for an undeclared stream", () => {
    const context: PdppTokenContext = {
      active: true,
      tokenKind: "owner",
      subjectId: "sub_1",
    };
    try {
      resolveReadScope(context, "unknown_stream", undefined);
      expect.unreachable();
    } catch (err) {
      expect((err as PdppError).code).toBe("not_found");
    }
  });

  it("maps grant_revoked inactiveReason to a 401 grant_revoked error", () => {
    const context: PdppTokenContext = {
      active: false,
      tokenKind: "client",
      subjectId: "sub_1",
      inactiveReason: "grant_revoked",
    };
    try {
      resolveReadScope(context, "messages", messagesDecl);
      expect.unreachable();
    } catch (err) {
      expect((err as PdppError).code).toBe("grant_revoked");
      expect((err as PdppError).status).toBe(401);
    }
  });

  it("maps grant_invalid inactiveReason to a 403 grant_invalid error", () => {
    const context: PdppTokenContext = {
      active: false,
      tokenKind: "client",
      subjectId: "sub_1",
      inactiveReason: "grant_invalid",
    };
    try {
      resolveReadScope(context, "messages", messagesDecl);
      expect.unreachable();
    } catch (err) {
      expect((err as PdppError).code).toBe("grant_invalid");
      expect((err as PdppError).status).toBe(403);
    }
  });

  it("maps an unknown/inactive token to 401 authentication_error", () => {
    const context: PdppTokenContext = {
      active: false,
      tokenKind: "client",
      subjectId: "sub_1",
    };
    try {
      resolveReadScope(context, "messages", messagesDecl);
      expect.unreachable();
    } catch (err) {
      expect((err as PdppError).code).toBe("authentication_error");
      expect((err as PdppError).status).toBe(401);
    }
  });
});

describe("recordWithinGrantTimeConstraint", () => {
  it("excludes a record at or after the exclusive `until` bound", () => {
    const streamGrant = clientGrant({
      time_constraint: {
        field: "source_created_at",
        until: "2026-06-01T00:00:00Z",
      },
    }).streams[0];
    expect(
      recordWithinGrantTimeConstraint(
        { source_created_at: "2026-06-01T00:00:00Z" },
        streamGrant,
      ),
    ).toBe(false);
  });

  it("includes a record strictly before `until`", () => {
    const streamGrant = clientGrant({
      time_constraint: {
        field: "source_created_at",
        until: "2026-06-01T00:00:00Z",
      },
    }).streams[0];
    expect(
      recordWithinGrantTimeConstraint(
        { source_created_at: "2026-05-31T23:59:59Z" },
        streamGrant,
      ),
    ).toBe(true);
  });
});

describe("recordKeyWithinGrantResources", () => {
  it("allows any record when resources is absent", () => {
    const streamGrant = clientGrant().streams[0];
    expect(recordKeyWithinGrantResources("any_key", streamGrant)).toBe(true);
  });

  it("restricts to the resources allowlist when present", () => {
    const streamGrant = clientGrant({ resources: ["msg_1"] }).streams[0];
    expect(recordKeyWithinGrantResources("msg_1", streamGrant)).toBe(true);
    expect(recordKeyWithinGrantResources("msg_2", streamGrant)).toBe(false);
  });
});

it("keeps current grants closed when the declaration gains a required private field", () => {
  const context: PdppTokenContext = {
    active: true,
    tokenKind: "client",
    grant: clientGrant({ fields: ["content"] }),
  };
  const changed = { ...messagesDecl, requiredFields: ["id", "private_note"] };
  expect(resolveReadScope(context, "messages", changed).fields).toEqual([
    "content",
  ]);
});

it("fails closed when candidate temporal authority has no frozen type", () => {
  const context: PdppTokenContext = {
    active: true,
    tokenKind: "client",
    grant: {
      ...clientGrant({ time_constraint: { field: "at", since: "2026-01-01" } }),
      version: "0.1.0-candidate",
    },
  };
  expect(() => resolveReadScope(context, "messages", messagesDecl)).toThrow(
    PdppError,
  );
});

describe("recordWithinGrantTimeConstraint operator report", () => {
  const streamGrant = clientGrant({
    time_constraint: {
      field: "source_created_at",
      until: "2026-06-01T00:00:00Z",
    },
  }).streams[0];

  it("reports the field once when the stored value is present but invalid", () => {
    const seen: string[] = [];
    expect(
      recordWithinGrantTimeConstraint(
        { source_created_at: "not-a-time", body: "secret" },
        streamGrant,
        (field) => seen.push(field),
      ),
    ).toBe(false);
    expect(seen).toEqual(["source_created_at"]);
  });

  it("does not report a valid value, an absent value, or a null value", () => {
    const seen: string[] = [];
    const report = (field: string) => seen.push(field);
    recordWithinGrantTimeConstraint(
      { source_created_at: "2026-05-31T00:00:00Z" },
      streamGrant,
      report,
    );
    recordWithinGrantTimeConstraint({}, streamGrant, report);
    recordWithinGrantTimeConstraint(
      { source_created_at: null },
      streamGrant,
      report,
    );
    expect(seen).toEqual([]);
  });

  it("does not report a valid record excluded only by the bound", () => {
    const seen: string[] = [];
    recordWithinGrantTimeConstraint(
      { source_created_at: "2026-06-02T00:00:00Z" },
      streamGrant,
      (field) => seen.push(field),
    );
    expect(seen).toEqual([]);
  });
});

it("maps an unsupported grant version to 400 unsupported_version", () => {
  const error = mapInactiveToError({
    active: false,
    inactiveReason: "unsupported_version",
  });
  expect(error.status).toBe(400);
  expect(error.code).toBe("unsupported_version");
});
