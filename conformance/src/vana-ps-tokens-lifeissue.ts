// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Whether the lifecycle fixture requires a refresh token in the answer to an issuance request.

/**
 * A request for a refresh token is a request for a continuous grant's token. The product issues refresh tokens only
 * for continuous grants (`mayIssueRefreshToken`, packages/core/src/pdpp/tokens.ts:96-99; Core 9, AS item 20), so a
 * single-use grant's token response carries none. The fixture therefore insists on a refresh token only when the
 * grant is not single-use; for a single-use grant it returns the product's answer unchanged and the case decides
 * (AS-20 single-use-only-response-omits-refresh-token reads the response itself).
 */
export function refreshTokenRequired(options: {
  readonly refresh?: boolean | undefined;
  readonly accessMode?: "continuous" | "single_use" | undefined;
}): boolean {
  return options.refresh === true && options.accessMode !== "single_use";
}
