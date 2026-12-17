/**
 * Where this package's identity, sealing and signing code gets its keys.
 * The keeper implements it in the front door, `testing/fake-keys.ts` in tests,
 * and the dstack client of `packages/enclave` until that package is deleted.
 */
export interface KeyDeriver {
  /**
   * The last epoch to ask a key for. Absent: MAX_EPOCH, the keeper's limit. Only
   * the dstack clients of `packages/enclave` raise it, to behave as before.
   */
  readonly maxEpoch?: number;
  /**
   * `path` alone picks the 32-byte key. `purpose` only labels it in
   * `signatureChain[0]`; the keeper takes none and uses its own for the path.
   *
   *   signatureChain[0]: app root key over keccak256(purpose || ":" || hex(pubkey))
   *   signatureChain[1]: KMS root key over
   *                      keccak256("dstack-kms-issued:" || appId || sec1(appRootPubkey))
   *
   * Both public keys are compressed. A link is r || s || recid, 65 bytes.
   */
  deriveKey(
    path: string,
    purpose: string,
  ): Promise<{ key: Uint8Array; signatureChain: Uint8Array[] }>;
}
