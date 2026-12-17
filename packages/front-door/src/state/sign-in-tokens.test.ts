import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import { createSignInTokens } from "./sign-in-tokens.js";

const key = new Uint8Array(32).fill(9);
const tokens = createSignInTokens(key);
const id = "0f8fad5b-d9cb-469f-a165-70867728950e";
const claims = { connectionId: id, generation: 12, expiresAt: 1700000000000 };
const other = "7c9e6679-7425-40de-944b-e07fc1f90ae7";

describe("sign-in tokens", () => {
  it("gives every front door the same token", () => {
    const lengthPrefixed = (text: string) =>
      Buffer.concat([Buffer.of(0, 0, 0, text.length), Buffer.from(text)]);
    const mac = createHmac("sha256", key);
    for (const part of [
      "vana.front-door.sign-in.v1",
      "access",
      id,
      "12",
      "1700000000000",
      "3",
    ])
      mac.update(lengthPrefixed(part));
    expect(tokens.token("access", claims, 3)).toBe(
      `access.${id}.12.1700000000000.${mac.digest("base64url")}`,
    );
    expect(createSignInTokens(key).code(id, 3)).toBe(tokens.code(id, 3));
  });

  it("reads back what it issued, for the same kind and era only", () => {
    const access = tokens.token("access", claims, 3);
    const code = tokens.code(id, 3);
    expect(tokens.readToken("access", access, 3)).toEqual(claims);
    expect(tokens.readCode(code, 3)).toEqual({ authorizationId: id });

    expect(tokens.readToken("refresh", access, 3)).toBeNull();
    expect(tokens.readCode(access, 3)).toBeNull();
    expect(tokens.readToken("access", code, 3)).toBeNull();
    for (const era of [2, 4]) {
      expect(tokens.readToken("access", access, era)).toBeNull();
      expect(tokens.readCode(code, era)).toBeNull();
    }
    const stranger = createSignInTokens(new Uint8Array(32));
    expect(stranger.readToken("access", access, 3)).toBeNull();
    expect(stranger.readCode(code, 3)).toBeNull();
  });

  it("refuses a token changed in any way", () => {
    const access = tokens.token("access", claims, 3);
    const changed = [
      "",
      access.replace("access", "refresh"),
      access.replace(id, other),
      access.replace(id, id.toUpperCase()),
      access.replace(".12.", ".13."),
      access.replace(".1700000000000.", ".1700000000001."),
      access.replace(".1700000000000.", "."),
      access.replace(".12.", ".012."),
      access.replace(".12.", ".1e1."),
      access.replace(".12.", ".-12."),
      `${access}=`,
      `${access}\n`,
      ` ${access}`,
      access.slice(0, -1),
      ...Array.from(
        access,
        (char, i) =>
          access.slice(0, i) + (char === "A" ? "B" : "A") + access.slice(i + 1),
      ),
    ];
    for (const token of changed)
      expect(tokens.readToken("access", token, 3), token).toBeNull();
  });
});
