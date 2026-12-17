import { createHmac, timingSafeEqual } from "node:crypto";
import { lengthPrefixed } from "./record-codec.js";
import { copyKey } from "./sign-in-keys.js";

const DOMAIN = "vana.front-door.sign-in.v1";
const ID = "([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})";
const MAC = "[A-Za-z0-9_-]{43}";
const CODE = new RegExp(`^code\\.${ID}\\.${MAC}$`);
const TOKEN = new RegExp(
  `^(access|refresh)\\.${ID}\\.([1-9][0-9]{0,14})\\.${MAC}$`,
);

export type TokenKind = "access" | "refresh";

/**
 * Tokens and sign-in codes that need no storage: each is computed from what it
 * names, so every front door gives the same one.
 *
 *   access.<connection id>.<generation>.<mac>
 *   refresh.<connection id>.<generation>.<mac>
 *   code.<authorization id>.<mac>
 *
 * The MAC also covers the sign-in era, so raising the era ends all of them. It
 * proves who issued a token, not that it still works: the record decides that.
 */
export interface SignInTokens {
  token(kind: TokenKind, id: string, generation: number, era: number): string;
  /** Null when not issued here, of another kind, or of another era. */
  readToken(
    kind: TokenKind,
    presented: string,
    era: number,
  ): { connectionId: string; generation: number } | null;
  code(authorizationId: string, era: number): string;
  readCode(presented: string, era: number): { authorizationId: string } | null;
}

export function createSignInTokens(tokenKey: Uint8Array): SignInTokens {
  const key = copyKey(tokenKey);
  const signed = (fields: string[], era: number) => {
    const mac = createHmac("sha256", key)
      .update(lengthPrefixed(DOMAIN, ...fields, String(era)))
      .digest("base64url");
    return [...fields, mac].join(".");
  };
  const token: SignInTokens["token"] = (kind, id, generation, era) =>
    signed([kind, id, String(generation)], era);
  const code: SignInTokens["code"] = (id, era) => signed(["code", id], era);

  return {
    token,
    code,
    readToken(kind, presented, era) {
      const [, presentedKind, connectionId, digits] =
        TOKEN.exec(presented) ?? [];
      if (presentedKind !== kind || !connectionId) return null;
      const generation = Number(digits);
      const expected = token(kind, connectionId, generation, era);
      return isEqual(presented, expected) ? { connectionId, generation } : null;
    },
    readCode(presented, era) {
      const [, authorizationId] = CODE.exec(presented) ?? [];
      if (!authorizationId) return null;
      const expected = code(authorizationId, era);
      return isEqual(presented, expected) ? { authorizationId } : null;
    },
  };
}

/** Takes the same time wherever the two differ. */
function isEqual(presented: string, expected: string): boolean {
  const [a, b] = [Buffer.from(presented), Buffer.from(expected)];
  return a.length === b.length && timingSafeEqual(a, b);
}
