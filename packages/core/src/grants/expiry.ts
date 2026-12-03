import { z } from "zod";

const gatewayExpiryInstant = z.iso.datetime({ offset: true });
const decimalSeconds = /^[1-9][0-9]{0,77}$/;
const maxUint256 = 2n ** 256n - 1n;

/** Gateway expiry is either perpetual, an ISO instant, or legacy uint256 seconds. */
export function checkGrantExpiry(
  expiresAt: unknown,
  nowMs: number,
): { status: "live" | "invalid" } | { status: "expired"; expiryMs: number } {
  if (expiresAt === null || expiresAt === "0") return { status: "live" };
  if (typeof expiresAt !== "string" || !Number.isFinite(nowMs)) {
    return { status: "invalid" };
  }

  let expiryMs = Number.NaN;
  if (decimalSeconds.test(expiresAt)) {
    const seconds = BigInt(expiresAt);
    if (seconds <= maxUint256) expiryMs = Number(seconds) * 1000;
  } else if (gatewayExpiryInstant.safeParse(expiresAt).success) {
    expiryMs = Date.parse(expiresAt);
  }

  if (!Number.isFinite(expiryMs)) return { status: "invalid" };
  if (expiryMs <= nowMs) return { status: "expired", expiryMs };
  return { status: "live" };
}
