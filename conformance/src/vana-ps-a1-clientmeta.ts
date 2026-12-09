// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * The client the kit named when it opened an authorization request.
 *
 * `StagedApproval.requestClientId` is the requester identity the suite compares with the one the consent review
 * reports. It has to come from the request the kit sent, never from the review response, so it is read from the
 * authorization request body the kit posted and not from anything the product answered.
 */

/** The `client_id` of an authorization request body the kit sent, or an empty member when it named none. */
export function requestClientIdFrom(sentBody: Readonly<Record<string, unknown>>): { requestClientId?: string } {
  const clientId = sentBody.client_id;
  return typeof clientId === "string" && clientId.length > 0 ? { requestClientId: clientId } : {};
}
