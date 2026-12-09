// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import type { VanaClockProcess } from "./vana-ps-clock-process.ts";

/** The server's own bound on a configured grant lifetime (packages/core/src/schemas/server-config.ts, 100 years). */
const MAX_GRANT_LIFETIME_SECONDS = 100 * 365 * 24 * 60 * 60;

/**
 * An operator's variant boot for the grant lifetime. The server reads a grant's lifetime from the registered client
 * in its own configuration (`grantLifetimeSeconds`, packages/server/src/pdpp/bootstrap.ts `grantExpiryFor`); no
 * request can choose it. When a case needs a grant that ends at a given time, this restarts the disposable server
 * on its own state directory with that lifetime in its configuration. Grants already issued keep their endings.
 * The grant is then issued through the ordinary routes, and the caller reads the ending back from the server's
 * answer: this control never reports an ending itself.
 *
 * The access-token lifetime is not offered: the server fixes it (packages/server/src/pdpp/bootstrap.ts builds its
 * token service with the default of one hour) and no configuration reaches it.
 */
export function grantLifetimeBoot(process: Pick<VanaClockProcess, "now" | "restart">) {
  // The boot's lifetime, once this control has set one; before that the launcher's own configuration applies.
  let booted: number | undefined;
  return {
    /**
     * Make the next grant end at `endsAt` (milliseconds). Returns false, and boots nothing, when the lifetime
     * from the fixture's present instant is not a whole number of seconds the server accepts.
     */
    async ensureEndsAt(endsAt: number): Promise<boolean> {
      const seconds = (endsAt - process.now()) / 1000;
      if (!Number.isSafeInteger(seconds) || seconds <= 0 || seconds > MAX_GRANT_LIFETIME_SECONDS) return false;
      if (seconds !== booted) {
        await process.restart(undefined, { grantLifetimeSeconds: seconds });
        booted = seconds;
      }
      return true;
    },
  };
}
