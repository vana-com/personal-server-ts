/**
 * Passes a seed request of the front door to KMS with the host's role. The
 * host sees an attestation document, which is public, and an answer that only
 * the sandbox's one-use key opens. It needs no secret: the AWS command line
 * tool takes the role's short-lived credentials from the instance itself.
 */

import { randomUUID } from "node:crypto";
import { rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { HostError } from "./errors.js";
import { CommandFailed, type HostSystem } from "./system.js";

/** The stored blob and what belongs to it. None of it is secret. */
export interface SeedBlob {
  /** Base64, as KMS returned it. */
  ciphertext: string;
  keyId: string;
  region: string;
  /** Names the network and the purpose. KMS checks it against the blob. */
  encryptionContext: Record<string, string>;
}

/** Both sides are base64 and are not changed on the way. */
export type KmsRelay = (attestationDocument: string) => Promise<string>;

export class KmsRefused extends HostError {
  constructor(
    readonly outcome: "denied" | "no-recipient-answer" | "unavailable",
  ) {
    super(outcome === "unavailable" ? "kms-unavailable" : "kms-refused");
  }
}

export function createKmsRelay(
  system: HostSystem,
  seed: SeedBlob,
  dir: string,
): KmsRelay {
  return async (attestationDocument) => {
    const path = join(dir, `kms-${randomUUID()}.json`);
    const request = {
      KeyId: seed.keyId,
      CiphertextBlob: seed.ciphertext,
      EncryptionContext: seed.encryptionContext,
      Recipient: {
        KeyEncryptionAlgorithm: "RSAES_OAEP_SHA_256",
        AttestationDocument: attestationDocument,
      },
    };
    try {
      await writeFile(path, JSON.stringify(request), { mode: 0o600 });
      const answer = await system.run("aws", [
        "kms",
        "decrypt",
        "--region",
        seed.region,
        "--cli-binary-format",
        "base64",
        "--cli-input-json",
        `file://${path}`,
        "--output",
        "json",
        "--no-cli-pager",
      ]);
      const { CiphertextForRecipient: sealed } = JSON.parse(answer) as {
        CiphertextForRecipient?: string;
      };
      if (!sealed) throw new KmsRefused("no-recipient-answer");
      return sealed;
    } catch (error) {
      if (error instanceof KmsRefused) throw error;
      const name =
        error instanceof CommandFailed
          ? /\((\w{1,64})\) when calling/.exec(error.stderr)?.[1]
          : undefined;
      const permanent = [
        "AccessDenied",
        "AccessDeniedException",
        "KMSInvalidStateException",
        "DisabledException",
        "IncorrectKeyException",
        "InvalidKeyUsageException",
        "NotFoundException",
        "InvalidCiphertextException",
      ];
      throw new KmsRefused(
        name && permanent.includes(name) ? "denied" : "unavailable",
      );
    } finally {
      await rm(path, { force: true });
    }
  };
}
