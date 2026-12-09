// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The Personal Server's client registry, as far as the conformance run can reach it.
//
// The suite's `controls.setClientIdentityNames` sets a test client's registered name and trust status, and the 24
// records that name it need that control. The server has no route or store that writes either. Its client registry is
// read at boot and holds no name or trust field, and the owner review builds the requester only from the client's own
// inline display and its fetched metadata document. So the control is left off, and the cases that need it read Not run
// with the reason below. Nothing here stands in for the missing write.

/** Why the identity records read Not run: the surface the server lacks, in words a published report can carry. */
export const VANA_CLIENT_IDENTITY_GAP =
  "Vana's Personal Server cannot set a client's registered name or trust status. Its client registry is read at boot and holds no name or trust field, and its owner review never reads a registry name or trust status. A binding name needs the client's metadata document, fetched over public HTTPS from its client_id URL; this run has no such host.";

/** The authorization family's `unavailable` entry: the reason the suite prints for the absent identity control. */
export const VANA_CLIENT_UNAVAILABLE: Readonly<Record<string, string>> = {
  setClientIdentityNames: VANA_CLIENT_IDENTITY_GAP,
};
