/** Moved to packages/front-door. Re-exported here until this package is deleted. */
import {
  sealingPath as limitedSealingPath,
  walletPath as limitedWalletPath,
  type SealedSecretVersion,
  type UserPsId,
} from "@opendatalabs/personal-server-ts-front-door/keys/identity/paths";

export * from "@opendatalabs/personal-server-ts-front-door/keys/identity/paths";

/** Without the front door's epoch limit, as before. */
export function walletPath(id: UserPsId, epoch: number): string {
  return limitedWalletPath(id, epoch, Infinity);
}

/** Without the front door's epoch limit, as before. */
export function sealingPath(
  id: UserPsId,
  epoch: number,
  version?: SealedSecretVersion,
): string {
  return limitedSealingPath(id, epoch, version, Infinity);
}
