import { describe, it, expect } from "vitest";
import {
  ProtocolError,
  MissingAuthError,
  InvalidSignatureError,
  UnregisteredBuilderError,
  NotOwnerError,
  ExpiredTokenError,
  GrantRequiredError,
  GrantExpiredError,
  GrantRevokedError,
  GrantOwnerMismatchError,
  ScopeMismatchError,
  FeeRequiredError,
  PsUnavailableError,
  ServerNotConfiguredError,
  ContentTooLargeError,
  DerivativeCycleError,
  DerivativeComputeUnavailableError,
} from "./catalog.js";
import { PdppError, type PdppErrorCode } from "./pdpp-catalog.js";

describe("refusals that involve the owner", () => {
  const OWNER = "0x1111111111111111111111111111111111111111";
  const OTHER = "0x2222222222222222222222222222222222222222";

  it("tells a signer who is not the owner nothing about the owner", () => {
    const err = new NotOwnerError({ signer: OTHER, expected: OWNER });

    expect(err.toJSON()).toEqual({
      error: {
        code: 401,
        errorCode: "NOT_OWNER",
        message: "Not the owner",
        details: { signer: OTHER },
      },
    });
    expect(err.details).toEqual({ signer: OTHER, expected: OWNER });
  });

  it("names neither owner when a grant came from another owner", () => {
    const err = new GrantOwnerMismatchError({
      grantId: "grant-1",
      expected: OWNER,
      actual: OTHER,
    });

    expect(err.toJSON()).toEqual({
      error: {
        code: 403,
        errorCode: "GRANT_OWNER_MISMATCH",
        message: "Grant was not issued by this server's owner",
        details: { grantId: "grant-1" },
      },
    });
    expect(err.details).toMatchObject({ expected: OWNER, actual: OTHER });
  });

  it("omits details when only an owner was recorded", () => {
    expect(new NotOwnerError({ expected: OWNER }).toJSON()).toEqual(
      new NotOwnerError().toJSON(),
    );
  });
});

describe("ProtocolError", () => {
  it("has correct code, errorCode, message, and details", () => {
    const details = { reason: "test" };
    const err = new ProtocolError(400, "BAD_REQUEST", "Bad request", details);

    expect(err.code).toBe(400);
    expect(err.errorCode).toBe("BAD_REQUEST");
    expect(err.message).toBe("Bad request");
    expect(err.details).toEqual({ reason: "test" });
  });

  it("toJSON() returns serializable object", () => {
    const err = new ProtocolError(400, "BAD_REQUEST", "Bad request", {
      field: "name",
    });
    const json = err.toJSON();

    expect(json).toEqual({
      error: {
        code: 400,
        errorCode: "BAD_REQUEST",
        message: "Bad request",
        details: { field: "name" },
      },
    });

    // Omits details when undefined
    const errNoDetails = new ProtocolError(400, "BAD_REQUEST", "Bad request");
    const jsonNoDetails = errNoDetails.toJSON();
    expect(jsonNoDetails).toEqual({
      error: {
        code: 400,
        errorCode: "BAD_REQUEST",
        message: "Bad request",
      },
    });

    // Roundtrips through JSON.stringify
    expect(() => JSON.stringify(json)).not.toThrow();
  });

  it("subclasses have correct HTTP code and error code", () => {
    const cases: Array<{
      Cls: new (d?: Record<string, unknown>) => ProtocolError;
      code: number;
      errorCode: string;
    }> = [
      { Cls: MissingAuthError, code: 401, errorCode: "MISSING_AUTH" },
      { Cls: InvalidSignatureError, code: 401, errorCode: "INVALID_SIGNATURE" },
      {
        Cls: UnregisteredBuilderError,
        code: 401,
        errorCode: "UNREGISTERED_BUILDER",
      },
      { Cls: NotOwnerError, code: 401, errorCode: "NOT_OWNER" },
      { Cls: ExpiredTokenError, code: 401, errorCode: "EXPIRED_TOKEN" },
      { Cls: GrantRequiredError, code: 403, errorCode: "GRANT_REQUIRED" },
      { Cls: GrantExpiredError, code: 403, errorCode: "GRANT_EXPIRED" },
      { Cls: GrantRevokedError, code: 403, errorCode: "GRANT_REVOKED" },
      { Cls: ScopeMismatchError, code: 403, errorCode: "SCOPE_MISMATCH" },
      { Cls: FeeRequiredError, code: 403, errorCode: "FEE_REQUIRED" },
      { Cls: PsUnavailableError, code: 503, errorCode: "PS_UNAVAILABLE" },
      {
        Cls: ServerNotConfiguredError,
        code: 500,
        errorCode: "SERVER_NOT_CONFIGURED",
      },
      { Cls: ContentTooLargeError, code: 413, errorCode: "CONTENT_TOO_LARGE" },
    ];

    for (const { Cls, code, errorCode } of cases) {
      const err = new Cls();
      expect(err.code).toBe(code);
      expect(err.errorCode).toBe(errorCode);
    }
  });

  it("all subclasses extend Error and ProtocolError", () => {
    const subclasses = [
      MissingAuthError,
      InvalidSignatureError,
      UnregisteredBuilderError,
      NotOwnerError,
      ExpiredTokenError,
      GrantRequiredError,
      GrantExpiredError,
      GrantRevokedError,
      ScopeMismatchError,
      FeeRequiredError,
      PsUnavailableError,
      ServerNotConfiguredError,
      ContentTooLargeError,
    ];

    for (const Cls of subclasses) {
      const err = new Cls();
      expect(err).toBeInstanceOf(Error);
      expect(err).toBeInstanceOf(ProtocolError);
    }
  });

  it("error name property is set to the class name", () => {
    expect(new ProtocolError(400, "X", "x").name).toBe("ProtocolError");
    expect(new MissingAuthError().name).toBe("MissingAuthError");
    expect(new InvalidSignatureError().name).toBe("InvalidSignatureError");
    expect(new UnregisteredBuilderError().name).toBe(
      "UnregisteredBuilderError",
    );
    expect(new NotOwnerError().name).toBe("NotOwnerError");
    expect(new ExpiredTokenError().name).toBe("ExpiredTokenError");
    expect(new GrantRequiredError().name).toBe("GrantRequiredError");
    expect(new GrantExpiredError().name).toBe("GrantExpiredError");
    expect(new GrantRevokedError().name).toBe("GrantRevokedError");
    expect(new ScopeMismatchError().name).toBe("ScopeMismatchError");
    expect(new FeeRequiredError().name).toBe("FeeRequiredError");
    expect(new PsUnavailableError().name).toBe("PsUnavailableError");
    expect(new ServerNotConfiguredError().name).toBe(
      "ServerNotConfiguredError",
    );
    expect(new ContentTooLargeError().name).toBe("ContentTooLargeError");
  });
});

describe("derivative question diagnostics", () => {
  it("includes the ordered cycle path in the conflict response", () => {
    const details = {
      derivedScope: "synthetic.summary",
      path: ["synthetic.summary", "synthetic.input", "synthetic.summary"],
    };
    const error = new DerivativeCycleError(details);
    expect(error.toJSON().error).toMatchObject({
      code: 409,
      errorCode: "DERIVATIVE_CYCLE",
      details,
    });
  });

  it("reports an unconfigured derivative engine instead of a missing question", () => {
    const error = new DerivativeComputeUnavailableError();
    expect(error.toJSON().error).toEqual({
      code: 503,
      errorCode: "DERIVATIVE_COMPUTE_UNAVAILABLE",
      message: "This server has no derivative compute configured",
    });
  });
});

describe("PDPP error response", () => {
  it("includes a provided field name and correlates each serialization to its request", () => {
    const error = new PdppError("invalid_expand", "Unknown expansion", {
      param: "expand",
    });
    expect(error.status).toBe(400);
    expect(error.toJSON("request-one")).toEqual({
      error: {
        type: "invalid_request_error",
        code: "invalid_expand",
        message: "Unknown expansion",
        param: "expand",
        request_id: "request-one",
      },
    });
    expect(error.toJSON("request-two").error.request_id).toBe("request-two");
  });

  it("distinguishes unavailable history from a missing result without adding an unset parameter", () => {
    const unavailable = new PdppError(
      "STREAM_HISTORY_UNAVAILABLE",
      "History unavailable",
    );
    const missing = new PdppError("not_found", "Not found");
    expect([unavailable.status, missing.status]).toEqual([503, 404]);
    expect([unavailable.type, missing.type]).toEqual([
      "api_error",
      "not_found_error",
    ]);
    expect(unavailable.toJSON("request-three").error).not.toHaveProperty(
      "param",
    );
  });

  it("fails loudly on an unknown code instead of emitting an error with no status or type", () => {
    const code = "future_code_not_in_catalog" as unknown as PdppErrorCode;
    expect(() => new PdppError(code, "Something new happened")).toThrow(
      RangeError,
    );
    expect(() => new PdppError(code, "Something new happened")).toThrow(
      'Unknown PdppErrorCode "future_code_not_in_catalog"',
    );
  });

  it("accepts an explicit status override for a future code, typed as a generic API error", () => {
    const code = "future_code_not_in_catalog" as unknown as PdppErrorCode;
    const error = new PdppError(code, "Something new happened", {
      status: 503,
    });
    expect(error.status).toBe(503);
    expect(error.type).toBe("api_error");
    expect(error.toJSON("request-four").error).toMatchObject({
      type: "api_error",
      code: "future_code_not_in_catalog",
      request_id: "request-four",
    });
  });
});
