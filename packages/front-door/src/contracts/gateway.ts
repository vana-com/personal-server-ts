import type { SealedEnvelope } from "../keys/sealing/envelope.js";

/**
 * GET /v1/identity/:userPsId/envelope, Web3Signed by the registered server key.
 * `envelopeVersion` says which secret it holds; the envelope's own `v` stays 1.
 */
export interface EnvelopeResponse {
  epoch: number;
  envelopeVersion: 1 | 2;
  envelope: SealedEnvelope;
}
