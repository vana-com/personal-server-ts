// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Which grants began without Account. With Account entry, an app's request is pushed to Account and Account's page opens
// the server session in the owner's browser. Some of the kit's own steps still open a server session themselves, with a
// POST /pdpp/v1/authorize that carries the owner's token. This notes each such call (time and the kit file that made it)
// beside the run's page captures, so a report can list the rules whose grant did not come through Account. It changes no
// request and no answer, and the browser's calls to the server never pass through here.
//
// Which case made the call: the suite appends one line per finished case to PDPP_CASE_TIMES_FILE, and a shard runs its cases
// one after another, so the case now running is the one after the lines already written. Each ledger line carries that
// count (`finishedCases`); the shard's case-times file, in the same order, names the case.
import { appendFileSync, existsSync, readFileSync } from "node:fs";

const MARK = Symbol.for("pdpp.kit-session-ledger");

export function recordKitOpenedSessions(file: string): void {
  const current = globalThis.fetch as typeof fetch & { [MARK]?: true };
  if (current[MARK]) return;
  const wrapped = ((input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    try {
      const request = input instanceof Request ? input : undefined;
      const href = request?.url ?? (input instanceof URL ? input.href : String(input));
      const method = (init?.method ?? request?.method ?? "GET").toUpperCase();
      if (method === "POST" && new URL(href).pathname.endsWith("/pdpp/v1/authorize")) {
        const site = (new Error().stack ?? "")
          .split("\n")
          .map((line) => line.trim())
          .find((line) => line.includes("/conformance/src/") && !line.includes("vana-kit-session-ledger"));
        const times = process.env.PDPP_CASE_TIMES_FILE;
        const finishedCases = times && existsSync(times) ? readFileSync(times, "utf8").split("\n").filter(Boolean).length : null;
        appendFileSync(file, `${JSON.stringify({ at: new Date().toISOString(), origin: new URL(href).origin, finishedCases, site: site?.replace(/^.*\/conformance\/src\//, "") ?? null })}\n`);
      }
    } catch {
      // A ledger line is never worth a request.
    }
    return current(input, init);
  }) as typeof fetch & { [MARK]?: true };
  wrapped[MARK] = true;
  globalThis.fetch = wrapped;
}
