export const PRIVATE_ADDRESS_ERROR_CODE = "ERR_PDPP_PRIVATE_ADDRESS";

export class PrivateAddressError extends Error {
  readonly code = PRIVATE_ADDRESS_ERROR_CODE;
  constructor(hostname: string, address?: string) {
    super(
      address
        ? `declaration host ${hostname} resolves to a non-public address: ${address}`
        : `declaration host ${hostname} did not resolve to any address`,
    );
    this.name = "PrivateAddressError";
  }
}

export function isPrivateAddressError(err: unknown): boolean {
  for (let e: unknown = err, depth = 0; e && depth < 4; depth += 1) {
    if (e instanceof PrivateAddressError) return true;
    if ((e as { code?: unknown }).code === PRIVATE_ADDRESS_ERROR_CODE) {
      return true;
    }
    e = (e as { cause?: unknown }).cause;
  }
  return false;
}
