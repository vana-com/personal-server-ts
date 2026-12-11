// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The resources family's `openFailureProbe`, on a throwaway Personal Server.
//
// A probe is the family itself, on a server the case may use freely, with a trace keyed by the HTTP `Request-Id` of an
// ordinary read. This server offers one trace through its ordinary behaviour: the notice its resource routes write to
// the operator when a time-bounded read leaves a record out because the record's stored time is not a valid time
// (packages/core/src/pdpp-http/pdpp-records.ts `reportInvalidStoredTime`: the stream, record key and field, never the
// value). The launcher starts the server as a child process and keeps what it writes (vana-ps-operator-log.ts).
//
// `traceFor(requestId)` finds that request in the recording proxy's own record, waits a short settle after the server
// answered, and reads the operator log written in the window of that request. A capture is complete only if the launcher
// has read something from the server at all (its start-up lines): with an empty log nothing was captured, and the trace
// is absent so the case is not run, never a pass or fail on silence. The server answers every other kind with no probe:
// it has no per-request trace of its lookups, of a retired checkpoint, of a storage fault or of a withheld context, and
// the kit adds none.

import type { ResourcesFamily } from "@pdpp/conformance-suite";
import { stop } from "@pdpp/conformance-suite";
import { disposableAt, invalidTimeReports } from "./vana-ps-operator-log.ts";
import { editStoredGrant, withoutRequiredFields } from "./vana-ps-stored-grant.ts";

type OpenFailureProbe = NonNullable<ResourcesFamily["openFailureProbe"]>;

/** How long after the server answered a request the kit waits for the server's output to reach the launcher. */
export const SETTLE_MS = 2000;

const requestIdOf = (headers: Readonly<Record<string, string | string[] | undefined>> | undefined): string | undefined => {
  const value = headers?.["request-id"];
  return Array.isArray(value) ? value[0] : value;
};

const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

/** `openFailureProbe` for the family on the throwaway server at `origin`; undefined when there is no such server. */
export function vanaOpenFailureProbe(origin: string, family: () => ResourcesFamily): OpenFailureProbe | undefined {
  return async (kind) => {
    const server = disposableAt(origin);
    if (kind === "legacy-authorization" && server) {
      // The probe is the family itself. The stored change is the whole arrangement: the same bearer, the same request.
      // The server writes no per-request trace of a refused read, so there is none to give; the case then reads a second,
      // untouched grant of the same server (it is the control that the restart alone does not refuse).
      return Object.assign(Object.create(family()) as ResourcesFamily, {
        close: async () => {},
        installLegacyAuthorization: async (grant: { readonly grantId: string }) => {
          await server.restart(async (stateDir) => {
            editStoredGrant(stateDir, grant.grantId, withoutRequiredFields, "sealed");
          });
        },
        traceFor: async () => null,
      });
    }
    if (!server || kind !== "invalid-stored-time") {
      throw stop.control(
        "resources.openFailureProbe",
        kind === "invalid-stored-time" || kind === "legacy-authorization"
          ? "A throwaway server whose operator log the launcher reads"
          : `The Personal Server keeps no per-request trace for a ${kind} failure, and the kit adds none`
      );
    }
    // The probe is the family itself: its members and its live fixture are the ones the case reads.
    return Object.assign(Object.create(family()) as ResourcesFamily, {
      close: async () => {},
      traceFor: async (requestId: string) => {
        const exchange = server.proxy
          .exchanges()
          .find(({ responseHeaders }) => requestIdOf(responseHeaders) === requestId);
        if (exchange?.respondedAt === undefined) return null;
        const until = exchange.respondedAt + SETTLE_MS;
        const left = until - Date.now();
        if (left > 0) await sleep(left);
        // Nothing read from the server at all is no capture: say nothing about what it wrote for this request.
        if (server.operatorLog.between(0, Number.POSITIVE_INFINITY) === "") return null;
        return { kind: "invalid-stored-time" as const, reports: invalidTimeReports(server.operatorLog.between(exchange.receivedAt - 50, until)) };
      },
    });
  };
}
