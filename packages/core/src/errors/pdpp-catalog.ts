/**
 * PDPP error catalog, spec-core.md Section 8 "Errors". This is a NEW,
 * separate catalog — it does NOT replace `./catalog.ts`, which serves the
 * existing non-PDPP Vana/DPP callers.
 *
 * Error shape is fixed by the spec:
 *   { error: { type, code, message, param?, request_id } }
 */

export type PdppErrorType =
  | "invalid_request_error"
  | "authentication_error"
  | "permission_error"
  | "not_found_error"
  | "gone_error"
  | "rate_limit_error"
  | "api_error";

export type PdppErrorCode =
  | "ACCOUNT_MODE_UNKNOWN"
  | "STREAM_READ_UNAVAILABLE"
  | "STREAM_HISTORY_UNAVAILABLE"
  | "invalid_cursor"
  | "invalid_request"
  | "invalid_expand"
  | "unknown_field"
  | "unsupported_version"
  | "authentication_error"
  | "authorization_state.unsupported_legacy_shape"
  | "field_not_granted"
  | "insufficient_scope"
  | "grant_stream_not_allowed"
  | "grant_time_range_exceeded"
  | "grant_expired"
  | "grant_revoked"
  | "grant_invalid"
  | "disclosure_unavailable"
  | "blob_not_found"
  | "range_not_satisfiable"
  | "instance_unavailable"
  | "not_found"
  | "conflict"
  | "update_required"
  | "append_only_delete_unsupported"
  | "cursor_expired"
  | "rate_limit_exceeded"
  | "api_error";

const STATUS_BY_CODE: Record<PdppErrorCode, number> = {
  ACCOUNT_MODE_UNKNOWN: 503,
  STREAM_READ_UNAVAILABLE: 503,
  STREAM_HISTORY_UNAVAILABLE: 503,
  invalid_cursor: 400,
  invalid_request: 400,
  invalid_expand: 400,
  unknown_field: 400,
  unsupported_version: 400,
  authentication_error: 401,
  "authorization_state.unsupported_legacy_shape": 401,
  field_not_granted: 403,
  insufficient_scope: 403,
  grant_stream_not_allowed: 403,
  grant_time_range_exceeded: 403,
  // spec-core §8 error table: inactive grants are 401 authentication_error
  // with the Bearer invalid_token challenge (RS item 19), not 403.
  grant_expired: 401,
  grant_revoked: 401,
  grant_invalid: 403,
  disclosure_unavailable: 403,
  blob_not_found: 404,
  // Not in the §8 table: a blob Range no byte of which exists (RFC 9110 §15.5.17).
  range_not_satisfiable: 416,
  instance_unavailable: 404,
  not_found: 404,
  // Not in the §8 table: a write refused by connection state. An unknown
  // code is opaque to a client, which falls back to the status (§8 Errors).
  conflict: 409,
  // Not in the §8 table: a record delete on a stream-sync account, whose
  // local database has no per-record owner delete (see the records route).
  update_required: 426,
  // Not in the §8 table: replication cannot carry an append-only delete yet
  // (merge-plan.ts `append_only_delete`), so a replicating store refuses it.
  append_only_delete_unsupported: 409,
  cursor_expired: 410,
  rate_limit_exceeded: 429,
  api_error: 500,
};

const TYPE_BY_CODE: Record<PdppErrorCode, PdppErrorType> = {
  ACCOUNT_MODE_UNKNOWN: "api_error",
  STREAM_READ_UNAVAILABLE: "api_error",
  STREAM_HISTORY_UNAVAILABLE: "api_error",
  invalid_cursor: "invalid_request_error",
  invalid_request: "invalid_request_error",
  invalid_expand: "invalid_request_error",
  unknown_field: "invalid_request_error",
  unsupported_version: "invalid_request_error",
  authentication_error: "authentication_error",
  "authorization_state.unsupported_legacy_shape": "authentication_error",
  field_not_granted: "permission_error",
  insufficient_scope: "permission_error",
  grant_stream_not_allowed: "permission_error",
  grant_time_range_exceeded: "permission_error",
  grant_expired: "authentication_error",
  grant_revoked: "authentication_error",
  grant_invalid: "permission_error",
  disclosure_unavailable: "permission_error",
  blob_not_found: "not_found_error",
  range_not_satisfiable: "invalid_request_error",
  instance_unavailable: "not_found_error",
  not_found: "not_found_error",
  conflict: "invalid_request_error",
  update_required: "invalid_request_error",
  append_only_delete_unsupported: "invalid_request_error",
  cursor_expired: "gone_error",
  rate_limit_exceeded: "rate_limit_error",
  api_error: "api_error",
};

export interface PdppErrorBody {
  error: {
    type: PdppErrorType;
    code: PdppErrorCode;
    message: string;
    param?: string;
    request_id: string;
  };
}

/**
 * A PDPP §8 error. `status` is derived from `code` per the spec's Errors
 * table; a known code always uses the catalog status and ignores
 * `options.status`. A future code this catalog doesn't yet know needs
 * `options.status`, an integer from 400 to 599. Without it, or with any
 * other value, the constructor fails loudly (RangeError) instead of
 * silently producing an error with no status or type. It is emitted with
 * type "api_error".
 */
export class PdppError extends Error {
  public readonly status: number;
  public readonly code: PdppErrorCode;
  public readonly type: PdppErrorType;
  public readonly param?: string;
  /**
   * A machine-readable refusal reason, when the code alone is too broad.
   * Not part of the §8 error body (RS item 6 keeps that body closed); routes
   * send it as the `PDPP-Refusal-Reason` response header.
   */
  public readonly reason?: string;

  constructor(
    code: PdppErrorCode,
    message: string,
    options?: { param?: string; status?: number; reason?: string },
  ) {
    super(message);
    this.name = "PdppError";
    this.code = code;
    const known = Object.hasOwn(STATUS_BY_CODE, code);
    const status = known ? STATUS_BY_CODE[code] : undefined;
    const type = known ? TYPE_BY_CODE[code] : undefined;
    if (status === undefined || type === undefined) {
      const given = options?.status;
      if (
        given === undefined ||
        !Number.isInteger(given) ||
        given < 400 ||
        given > 599
      ) {
        throw new RangeError(
          `Unknown PdppErrorCode "${code}": pass an integer status from 400 to 599`,
        );
      }
      this.status = given;
      this.type = "api_error";
    } else {
      this.status = status;
      this.type = type;
    }
    this.param = options?.param;
    this.reason = options?.reason;
  }

  toJSON(requestId?: string): PdppErrorBody {
    const id =
      typeof requestId === "string" && requestId.trim()
        ? requestId
        : crypto.randomUUID();
    return {
      error: {
        type: this.type,
        code: this.code,
        message: this.message,
        ...(this.param !== undefined && { param: this.param }),
        request_id: id,
      },
    };
  }
}
