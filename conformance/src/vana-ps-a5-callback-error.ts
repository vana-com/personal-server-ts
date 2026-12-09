// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The error the product put in its own callback redirect. When the owner's decision ends at the client's registered
// redirect_uri with `error=...` instead of a `code`, that error is the product's answer to the request; the suite's
// refusal check reads it from the outcome. Nothing is invented: a Location that is not the registered redirect_uri,
// or that carries no `error`, yields nothing.

export interface CallbackError {
  readonly errorCode: string;
  readonly description?: string;
}

/** The `error` (and `error_description`) the 302 Location carries when it is the registered redirect_uri, else null. */
export function callbackError(location: string | null, redirectUri: string): CallbackError | null {
  if (!location) {
    return null;
  }
  let target: URL;
  let registered: URL;
  try {
    target = new URL(location);
    registered = new URL(redirectUri);
  } catch {
    return null;
  }
  if (target.origin !== registered.origin || target.pathname !== registered.pathname) {
    return null;
  }
  const errorCode = target.searchParams.get("error");
  if (!errorCode) {
    return null;
  }
  const description = target.searchParams.get("error_description");
  return { errorCode, ...(description ? { description } : {}) };
}

/** The refusal outcome a callback error stands for: the 302 stays the status, the product's `error` is the code. */
export function callbackErrorOutcome(
  location: string | null,
  redirectUri: string
): { status: 302; errorCode: string; body: { error: string; error_description?: string } } | null {
  const found = callbackError(location, redirectUri);
  if (!found) {
    return null;
  }
  return {
    status: 302,
    errorCode: found.errorCode,
    body: { error: found.errorCode, ...(found.description ? { error_description: found.description } : {}) },
  };
}
