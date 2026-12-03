import type { GatewayGrantResponse } from "@opendatalabs/vana-sdk/browser";
import { z } from "zod";
import { ProtocolError } from "../errors/catalog.js";

const gatewayExpiryInstant = z.iso.datetime({ offset: true });
const decimalSeconds = /^[1-9][0-9]{0,77}$/;
const subMillisecondRemainder = /\.\d{3}0*[1-9]/;
const maxUint256 = 2n ** 256n - 1n;
const settledStatuses = new Set(["confirmed", "finalized", "active"]);

/** Undefined denotes invalid input. Null denotes an explicit perpetual grant. */
export function parseGatewayGrantDeadline(
  value: unknown,
): { expiryMs: number; unixSeconds: bigint } | null | undefined {
  if (value === null || value === "0") return null;
  if (typeof value !== "string") return undefined;
  if (decimalSeconds.test(value)) {
    const unixSeconds = BigInt(value);
    return unixSeconds <= maxUint256
      ? { expiryMs: Number(unixSeconds) * 1000, unixSeconds }
      : undefined;
  }
  if (!gatewayExpiryInstant.safeParse(value).success) return undefined;
  const millis = Date.parse(value);
  if (!Number.isFinite(millis)) return undefined;
  // An integer clock first reaches a fractional instant on the next tick.
  const expiryMs = millis + (subMillisecondRemainder.test(value) ? 1 : 0);
  // Gateway grant signing uses whole seconds. Carrying over a deadline must
  // round down so replacing a grant cannot extend it.
  return { expiryMs, unixSeconds: BigInt(Math.floor(millis / 1000)) };
}

export function assertGatewayGrantShape(grant: unknown): void {
  const row = grant as Record<string, unknown> | null | undefined;
  if (
    !row ||
    typeof row !== "object" ||
    typeof row.id !== "string" ||
    typeof row.granteeId !== "string" ||
    !Array.isArray(row.scopes) ||
    !row.scopes.every((scope) => typeof scope === "string") ||
    (row.grantorAddress != null && typeof row.grantorAddress !== "string") ||
    (row.revokedAt != null && typeof row.revokedAt !== "string")
  ) {
    throw new ProtocolError(
      502,
      "BAD_GATEWAY",
      "Grant lookup returned an invalid response",
    );
  }
}

export function gatewayGrantLiveness(
  grant: Pick<
    GatewayGrantResponse,
    "revokedAt" | "expiresAt" | "expired" | "status"
  >,
  nowMs: number,
  options?: { requireSettlement?: boolean },
):
  | { status: "revoked" | "invalid-expiry" | "unsettled" }
  | { status: "expired"; expiryMs?: number }
  | { status: "live"; unixSeconds: bigint | null } {
  if (grant.revokedAt !== null) return { status: "revoked" };
  // Some wire responses carry a status outside the SDK's settlement union.
  const status: string | undefined = grant.status;
  if (grant.expired === true || status === "expired")
    return { status: "expired" };
  if (
    (status !== undefined && typeof status !== "string") ||
    (grant.expired !== undefined && typeof grant.expired !== "boolean")
  )
    return { status: "unsettled" };
  if (
    options?.requireSettlement &&
    (!settledStatuses.has(status ?? "") || grant.expired !== false)
  ) {
    return { status: "unsettled" };
  }
  const deadline = parseGatewayGrantDeadline(grant.expiresAt);
  if (deadline === undefined || !Number.isFinite(nowMs))
    return { status: "invalid-expiry" };
  if (deadline !== null && deadline.expiryMs <= nowMs) {
    return { status: "expired", expiryMs: deadline.expiryMs };
  }
  return { status: "live", unixSeconds: deadline?.unixSeconds ?? null };
}
