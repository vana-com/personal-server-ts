import { createHash } from "node:crypto";
import type {
  McpConnectionGrant,
  McpOAuthTokenOutput,
} from "@opendatalabs/personal-server-ts-core/mcp";
import { createFakeKeyDeriver } from "../testing/index.js";
import {
  createHostedSignIn,
  type HostedSignIn,
  type HostedSignInOptions,
} from "./hosted-sign-in.js";
import { createRecordCodec } from "./record-codec.js";
import { raiseSignInEra } from "./sign-in-era.js";
import { deriveSignInKeys } from "./sign-in-keys.js";
import type { StateTable } from "./state-table.js";

export const KEYS = await deriveSignInKeys(createFakeKeyDeriver());
export const TABLE_NAME = "sign-ins";
export const CODEC = createRecordCodec({ key: KEYS.state, table: TABLE_NAME });

export const OWNER = "0x1111111111111111111111111111111111111111";
export const OTHER_OWNER = "0x2222222222222222222222222222222222222222";
export const CLIENT = "claude";
export const REDIRECT_URI = "https://claude.ai/api/mcp/auth_callback";
export const VERIFIER = "v".repeat(48);
export const CHALLENGE = createHash("sha256")
  .update(VERIFIER)
  .digest("base64url");
export const GRANTS: McpConnectionGrant[] = [
  { grantId: "0xabc", scopes: ["spotify.profile"] },
];

export const setEra = (table: StateTable, era: number) =>
  raiseSignInEra({ table, codec: CODEC }, era);

export function openFrontDoor(
  table: StateTable,
  options: Partial<HostedSignInOptions> = {},
): HostedSignIn {
  return createHostedSignIn({
    table,
    tableName: TABLE_NAME,
    keys: KEYS,
    minimumEra: 1,
    ...options,
  });
}

export const startSignIn = (door: HostedSignIn, clientId = CLIENT) =>
  door.createPending({
    clientId,
    redirectUri: REDIRECT_URI,
    codeChallenge: CHALLENGE,
    codeChallengeMethod: "S256",
    scope: "vana:read",
    state: "client-state",
  });

export const approval = (authorizationId: string, owner = OWNER) => ({
  authorizationId,
  binding: { owner: owner as `0x${string}`, chainId: 14800 },
  grants: GRANTS,
});

export const redemption = (authorizationCode: string) => ({
  authorizationCode,
  codeVerifier: VERIFIER,
  clientId: CLIENT,
  redirectUri: REDIRECT_URI,
});

export const renewal = (pair: McpOAuthTokenOutput) => ({
  refreshToken: pair.refreshToken,
  clientId: CLIENT,
});

export async function approvedSignIn(door: HostedSignIn) {
  const pending = await startSignIn(door);
  const { authorizationCode } = await door.approve(
    approval(pending.authorizationId),
  );
  return { ...pending, code: authorizationCode };
}

export async function signedIn(door: HostedSignIn) {
  const approved = await approvedSignIn(door);
  return { ...approved, pair: await door.redeem(redemption(approved.code)) };
}
