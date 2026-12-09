// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The declaration set of the "no-consent-time" boot, for the authorization cases that ask `controls.setEligibility`
// for "temporal-capability" (AS-27c, AS-27d): the owner's privately accepted declaration lacks the consent-time
// field of the date-time stream, so a public-valid time range on it is one the owner's own declaration cannot meet.
//
// It is the selection fixture's own declaration with that one field removed from that one stream. The launcher writes
// it beside the others and the variant clock boot reads it in place of the ordinary one. No product code and no
// stored data is touched: the variant is a different launcher input to a different throwaway server.

import { SELECTION_FIXTURE as FIXTURE } from "@pdpp/conformance-suite";
import { vanaSelectionDeclaration } from "./vana-ps-selection.ts";

type Json = Record<string, unknown>;

export function vanaSelectionNoConsentTimeDeclaration(): Json {
  const base = vanaSelectionDeclaration();
  const streams = (Array.isArray(base.streams) ? base.streams : []).map((stream: Json) => {
    if (stream.name !== FIXTURE.dateTime) return stream;
    const { consent_time_field: _field, consent_time_content_may_exceed: _exceed, ...rest } = stream;
    return rest;
  });
  return { ...base, streams };
}
