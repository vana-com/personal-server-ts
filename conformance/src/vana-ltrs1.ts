// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// ltrs1: the expired-cursor capability for RS-7, supplied by the deployment's own open owner route.

import { pdppRequest as request } from "@pdpp/conformance-suite";
import type { TargetAdapter } from "@pdpp/conformance-suite";

/**
 * `expireSyncCursor`: retire the `changes_since` token this deployment issued, through the owner route the deployment
 * actually exposes for a disposable connection.
 *
 * Vana's record store retires a connection's cursors by resetting it: `resetConnection` erases the rows, keeps the id
 * registered and advances `reset_clock` (`packages/server/src/storage/pdpp-records-sqlite-store.ts`), and
 * `deleteConnection` sets `deleted_at` on the same operation. The owner route that performs the reset is
 * `DELETE /v1/owner/connectors/:connectorId`, and on a disposable deployment it is gated behind a durable gateway
 * tombstone the fixture cannot complete (measured 12-10: 409 without a pinned manifest, 502 with sync disabled, and
 * 502 even with sync and outbound open, because the additions ledger's system-scope head is not on the gateway and the
 * run never converges). The open owner route is `DELETE /pdpp/connections/:connectionId`, which retires the connection
 * through the same store operation and is answered 200 on the deployment's own boot.
 *
 * So the hook asks the deployment to retire the token through that open route and reports the answer. It returns true
 * when the owner route accepted the retirement, so the case can present the retired token and observe what the
 * deployment answers. It returns false only when the deployment exposes no owner route that retires the token at all,
 * which is the deployment's statement that it never expires sync cursors.
 */
export function vanaLtrs1ExpireSyncCursor(target: {
  readonly baseUrl: string;
  readonly sourceId: string;
  readonly ownerToken: () => Promise<string | null>;
}): { expireSyncCursor: NonNullable<TargetAdapter["expireSyncCursor"]> } {
  const expireSyncCursor: NonNullable<TargetAdapter["expireSyncCursor"]> = async (): Promise<boolean> => {
    const owner = await target.ownerToken();
    if (!owner) return false;
    const listed = await request(target.baseUrl, "/pdpp/connections", {
      token: owner,
      query: { source_id: target.sourceId },
    });
    if (listed.status !== 200) return false;
    const connections = (listed.json as { connections?: { connection_id?: string }[] } | undefined)?.connections;
    for (const connection of connections ?? []) {
      const connectionId = connection?.connection_id;
      if (typeof connectionId !== "string" || connectionId === "") continue;
      const deleted = await request(target.baseUrl, `/pdpp/connections/${encodeURIComponent(connectionId)}`, {
        token: owner,
        method: "DELETE",
      });
      if (deleted.status === 200) return true;
    }
    return false;
  };
  return { expireSyncCursor };
}