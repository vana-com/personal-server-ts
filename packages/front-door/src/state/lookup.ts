import { createHmac } from "node:crypto";
import { lengthPrefixed } from "./record-codec.js";

export function lookup(key: Uint8Array, ...parts: string[]) {
  return createHmac("sha256", key)
    .update(lengthPrefixed(...parts))
    .digest("base64url");
}
export const ownerPk = (key: Uint8Array, owner: string) =>
  "O#" + lookup(key, "owner", owner.toLowerCase());
